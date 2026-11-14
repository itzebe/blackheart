"""Model router: privacy-gated routing, quota tracking, and role dispatch.

The router is where the mission's privacy rules (B3) are actually enforced:

  * **Local-only by default.** With no provider configured, every request goes to
    the offline :class:`~blackheart.providers.adapters.LocalProvider`. Zero-provider
    mode is a real, working mode, not an error.
  * **Classification gate.** A request carries a :class:`DataClass`. Anything above
    the configured ceiling (default ``PUBLIC``) is routed to the local provider and
    never transmitted; ``SECRET`` is hard-blocked everywhere.
  * **No fabricated fallback.** If a remote provider fails and the material is
    above the ceiling, the router does not silently downgrade to a remote retry --
    it reports the failure and the reason.

Quota tracking is local and advisory: it counts calls/tokens per provider per day
so a run can stop before hitting an unknown provider cap. It cannot see the
provider's real remaining quota and says so.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Optional

from .adapters import (
    HealthResult,
    LocalProvider,
    ModelResponse,
    MockProvider,
    OpenAICompatibleProvider,
    Provider,
)
from .registry import (
    REMOTE_DEFAULT_CEILING,
    DataClass,
    ProviderSpec,
    all_providers,
    get_spec,
    may_transmit,
)
from .roles import ROLES, RoleResult, summarise
from ..doctrine import doctrine_prompt_block
from ..mindset import ATTACKER_QUESTION, prompt_block

# The identity + question + doctrine that must lead *every* prompt the router
# sends, known role or not. This mirrors the block :mod:`blackheart.providers.roles`
# prepends to each canonical role, and is applied here so an unknown role cannot
# reach a model without the attacker question. Built once; the guard makes it
# idempotent.
_LENS = prompt_block() + " " + doctrine_prompt_block()


class PrivacyViolation(RuntimeError):
    """Raised when a caller tries to send material it may not transmit."""


@dataclass
class RouteDecision:
    provider: str
    model: str
    reason: str
    local: bool
    data_class: str
    ceiling: str

    def to_dict(self) -> dict:
        return {
            "provider": self.provider, "model": self.model, "reason": self.reason,
            "local": self.local, "data_class": self.data_class, "ceiling": self.ceiling,
        }


class QuotaTracker:
    """Per-provider, per-day call/token counts. Advisory, never authoritative.

    This tracks what *BLACKHEART* has spent; it cannot know a provider's real
    remaining allowance. It exists to stop a run before an unknown cap, and to
    make usage visible. It is persisted as JSONL so a resumed run keeps counting.
    """

    def __init__(self, path: str | os.PathLike | None = None) -> None:
        self.path = Path(path) if path else None
        self._counts: dict[str, dict] = {}
        if self.path and self.path.exists():
            self._load()

    def _today(self) -> str:
        return date.today().isoformat()

    def record(self, provider: str, *, calls: int = 1, prompt_tokens: int = 0,
               completion_tokens: int = 0) -> None:
        day = self._today()
        entry = self._counts.setdefault(f"{provider}:{day}",
                                        {"provider": provider, "day": day,
                                         "calls": 0, "prompt_tokens": 0,
                                         "completion_tokens": 0})
        entry["calls"] += calls
        entry["prompt_tokens"] += prompt_tokens
        entry["completion_tokens"] += completion_tokens
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")

    def _load(self) -> None:
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            self._counts[f"{e['provider']}:{e['day']}"] = e

    def usage(self) -> list[dict]:
        return sorted(self._counts.values(), key=lambda e: (e["day"], e["provider"]))

    def today(self, provider: str) -> dict:
        return self._counts.get(f"{provider}:{self._today()}",
                                {"provider": provider, "day": self._today(),
                                 "calls": 0, "prompt_tokens": 0,
                                 "completion_tokens": 0})


class ModelRouter:
    """Route a completion request to a provider, respecting privacy and quotas.

    ``providers`` overrides the registry (used by tests with mocks). ``ceiling`` is
    the highest data classification allowed off-host; the default is PUBLIC.
    """

    def __init__(
        self,
        *,
        providers: Optional[dict[str, Provider]] = None,
        ceiling: str = REMOTE_DEFAULT_CEILING,
        prefer: Optional[list[str]] = None,
        quota: Optional[QuotaTracker] = None,
        local: Optional[Provider] = None,
    ) -> None:
        self._providers = providers or {}
        self.ceiling = ceiling
        self.prefer = prefer or []
        self.quota = quota or QuotaTracker()
        self.local = local or LocalProvider()

    # -- provider construction ------------------------------------------- #
    @classmethod
    def from_env(cls, *, ceiling: str = REMOTE_DEFAULT_CEILING,
                 prefer: Optional[list[str]] = None,
                 quota_path: str | os.PathLike | None = None) -> "ModelRouter":
        """Build a router from the environment: a provider is available only if
        its key env var is set (or it needs no key) AND it is permitted.

        A keyless provider is **opt-in** (listed in ``BLACKHEART_PROVIDERS``),
        because an unauthenticated public gateway has unverified reliability and
        data-handling terms: it must not become the silent default. With nothing
        configured the router is local-only, which is the intended default.
        """
        import os as _os

        opted_in = {
            p.strip() for p in _os.environ.get("BLACKHEART_PROVIDERS", "").split(",")
            if p.strip()
        }
        providers: dict[str, Provider] = {}
        for spec in all_providers():
            if not spec.openai_compatible:
                continue  # Cloudflare-style endpoints are not wired; not guessed
            if not spec.default_model:
                continue  # no confirmed model id -> do not fabricate one
            if spec.requires_key:
                if not _os.environ.get(spec.env_key, "").strip():
                    continue
            elif spec.name not in opted_in:
                # Keyless providers stay off unless explicitly opted in.
                continue
            providers[spec.name] = OpenAICompatibleProvider(spec)
        return cls(providers=providers, ceiling=ceiling, prefer=prefer,
                   quota=QuotaTracker(quota_path))

    # -- routing ---------------------------------------------------------- #
    def available(self) -> list[str]:
        return sorted(self._providers)

    def route(self, data_class: str = DataClass.PUBLIC,
              *, role: str = "") -> RouteDecision:
        """Decide where a request goes, and record why. Never transmits here."""
        if not may_transmit(data_class, self.ceiling) or not self._providers:
            why = ("data class above the off-host ceiling"
                   if not may_transmit(data_class, self.ceiling)
                   else "no remote provider configured (zero-provider mode)")
            return RouteDecision("local", "local-rulebased", why, True,
                                 data_class, self.ceiling)
        chosen = self.prefer[0] if self.prefer and self.prefer[0] in self._providers \
            else self.available()[0]
        try:
            model = get_spec(chosen).default_model
        except KeyError:
            # An injected provider (e.g. a test mock) has no registry entry; the
            # caller supplies the model, so do not fabricate one here.
            model = ""
        return RouteDecision(chosen, model, "remote provider available and permitted",
                             False, data_class, self.ceiling)

    # -- execution -------------------------------------------------------- #
    def complete(
        self, prompt: str, *, role: str = "", data_class: str = DataClass.PUBLIC,
        model: str = "", system: str = "", json_schema: Optional[dict] = None,
        timeout: int = 60, max_retries: int = 2,
    ) -> RoleResult:
        """Run one role completion, enforcing the privacy gate before any send.

        A known role always uses its canonical system prompt; ``system`` is
        *appended* to it, never substituted for it, so the attacker question
        cannot be dropped. For an unknown role ``system`` is used as given. The
        result is always a :class:`RoleResult`; a failure is ``ok=False`` with the
        reason.
        """
        role_obj = ROLES.get(role)
        # A known role ALWAYS carries its canonical system prompt (persona +
        # attacker question + doctrine + the role's own question). A caller may
        # add instructions after it but may never replace it: `system=` is an
        # *addition*, not an override, so no path can silently drop the question.
        if role_obj is not None:
            sys_prompt = role_obj.system
            if system:
                sys_prompt = f"{sys_prompt}\n\n{system}"
        else:
            # An unknown role must not be a hole through which the question
            # escapes. The lens always leads; the caller's `system` is appended,
            # never substituted. This makes the guarantee structural rather than
            # dependent on every caller choosing a canonical role.
            sys_prompt = _LENS
            if system:
                sys_prompt = f"{sys_prompt}\n\n{system}"
        schema = json_schema if json_schema is not None else (
            role_obj.schema if role_obj else None)

        if data_class == DataClass.SECRET:
            raise PrivacyViolation(
                "SECRET material (credentials, keys, tokens, customer data) is "
                "never transmitted off-host, at any ceiling")

        decision = self.route(data_class, role=role)
        if decision.local:
            resp = self.local.complete(prompt, model=model, system=sys_prompt,
                                       json_schema=schema, timeout=timeout)
            self.quota.record("local")
            return RoleResult.from_response(role, resp, data_class)
        provider = self._providers[decision.provider]
        resp = provider.complete(prompt, model=model or decision.model,
                                 system=sys_prompt, json_schema=schema,
                                 timeout=timeout, max_retries=max_retries)
        self.quota.record(decision.provider, prompt_tokens=resp.prompt_tokens,
                          completion_tokens=resp.completion_tokens)
        return RoleResult.from_response(role, resp, data_class)

    def run_roles(
        self, prompt: str, *, roles: list[str], data_class: str = DataClass.PUBLIC,
        timeout: int = 60,
    ) -> list[RoleResult]:
        """Run several roles on the same material, preserving each answer.

        This is the *independent-intelligence* pattern: different questions, not
        the same question repeated. Disagreement is preserved by design.
        """
        results = []
        for role in roles:
            results.append(self.complete(prompt, role=role, data_class=data_class,
                                         timeout=timeout))
        return results

    def summarise(self, results: list[RoleResult]) -> dict:
        return summarise(results)

    # -- health / benchmark ---------------------------------------------- #
    def health(self, *, timeout: int = 15) -> list[HealthResult]:
        out = [self.local.health(timeout=timeout)]
        for name, provider in sorted(self._providers.items()):
            try:
                out.append(provider.health(timeout=timeout))
            except Exception as exc:  # a provider must not break the health run
                out.append(HealthResult(name, False, f"{type(exc).__name__}: {exc}"))
        return out

    def usage(self) -> list[dict]:
        return self.quota.usage()


def build_router(*, ceiling: str = REMOTE_DEFAULT_CEILING,
                 prefer: Optional[list[str]] = None,
                 quota_path: str | os.PathLike | None = None) -> ModelRouter:
    """The default entry point used by the CLI."""
    return ModelRouter.from_env(ceiling=ceiling, prefer=prefer, quota_path=quota_path)
