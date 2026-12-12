"""Provider adapters for the multi-model research layer (mission Part B).

One small interface, several implementations:

  * :class:`OpenAICompatibleProvider` -- any provider that speaks the OpenAI
    ``/chat/completions`` shape (OpenRouter, Groq, Gemini's compatibility
    endpoint, NVIDIA NIM, SambaNova, Z.ai, Cloudflare Workers AI, Mistral,
    Cohere's compatibility endpoint, LLM7, Cerebras, Kilo, Together). The
    differences that matter (base URL, key env var, model ids) live in the
    registry, not in this class.
  * :class:`LocalProvider` -- a **local-only** deterministic engine. It makes no
    network call at all, so zero-provider mode works and private evidence never
    leaves the host. It is rule-based, not a language model, and says so.
  * :class:`MockProvider` -- a scripted provider for tests. Every response is
    labelled ``simulated=True`` and is never presented as real research.

Nothing here fabricates a result. A provider that fails returns ``ok=False`` with
the error; a caller must handle it rather than treat an empty string as an answer.
Only the standard library is used (``urllib``), so no dependency is added.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Optional, Protocol

from .registry import api_keys, candidate_models, key_names, resolved_model


def user_agent() -> str:
    """The client that identifies itself to a provider.

    ``urllib``'s default ``Python-urllib/x.y`` is refused by some provider edges
    (Groq answered HTTP 403 ``error code: 1010`` for it and accepted every
    normal identification below), so the product names itself, truthfully and
    overridably. No browser fingerprint is spoofed.
    """
    import os as _os

    override = _os.environ.get("BLACKHEART_HTTP_USER_AGENT", "").strip()
    if override:
        return override
    try:
        from .. import __version__ as version
    except Exception:  # pragma: no cover - version import is optional
        version = "dev"
    return f"Blackheart/{version} (+https://github.com/itzebe/blackheart)"


class ProviderError(RuntimeError):
    """Raised for a provider-level failure that is not a network hiccup."""


@dataclass
class ModelResponse:
    """The result of one completion. ``ok`` is the single honest success flag."""

    provider: str
    model: str
    text: str = ""
    structured: Optional[dict] = None
    ok: bool = False
    error: str = ""
    latency_ms: float = 0.0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    retries: int = 0
    simulated: bool = False   # True for mock/local engines: never real research
    raw_status: int = 0

    def to_dict(self) -> dict:
        return {
            "provider": self.provider, "model": self.model, "ok": self.ok,
            "text": self.text, "structured": self.structured, "error": self.error,
            "latency_ms": round(self.latency_ms, 1),
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "retries": self.retries, "simulated": self.simulated,
            "raw_status": self.raw_status,
        }


@dataclass
class HealthResult:
    provider: str
    healthy: bool
    detail: str
    latency_ms: float = 0.0
    models: list[str] = field(default_factory=list)
    requires_key: bool = True
    key_present: bool = False
    #: The model id that actually answered the probe, when the provider is healthy.
    model: str = ""

    def to_dict(self) -> dict:
        return {
            "provider": self.provider, "healthy": self.healthy, "detail": self.detail,
            "latency_ms": round(self.latency_ms, 1), "models": self.models,
            "requires_key": self.requires_key, "key_present": self.key_present,
            "model": self.model,
        }


class Provider(Protocol):
    """The one method every provider must implement."""

    name: str

    def complete(
        self, prompt: str, *, model: str = "", system: str = "",
        json_schema: Optional[dict] = None, timeout: int = 60,
        max_retries: int = 2,
    ) -> ModelResponse: ...

    def health(self, *, timeout: int = 15) -> HealthResult: ...


# --------------------------------------------------------------------------- #
# Real, network-backed provider (OpenAI-compatible)
# --------------------------------------------------------------------------- #

class OpenAICompatibleProvider:
    """A provider that speaks the OpenAI ``/chat/completions`` wire shape.

    Retries on transient failures (5xx, timeouts, connection errors) with
    exponential backoff, and honours ``Retry-After`` on 429. A 4xx other than 429
    is not retried: it is a request problem, not a transient one.
    """

    def __init__(self, spec) -> None:
        self.spec = spec
        self.name = spec.name

    def _keys(self) -> list[tuple[str, str]]:
        """Every usable ``(env var name, key)`` pair, in priority order.

        An operator may hold several keys for one provider (``GEMINI_API_KEY_A``
        and ``_B``). A dead or rate-limited key must not make a live credential
        look absent, so the call rotates through them instead of failing on the
        first.
        """
        names = key_names(self.spec)
        keys = api_keys(self.spec)
        if not keys:
            return [("", "")]
        return list(zip(names, keys))

    def _api_key(self) -> str:
        pairs = self._keys()
        return pairs[0][1] if pairs else ""

    def complete(
        self, prompt: str, *, model: str = "", system: str = "",
        json_schema: Optional[dict] = None, timeout: int = 60,
        max_retries: int = 2,
    ) -> ModelResponse:
        key = self._api_key()
        # Resolve once, here, so a call that omits ``model`` uses exactly the id the
        # health probe verified. Defaulting to ``spec.default_model`` instead would
        # let the probe certify an overridden, live model while the real call went
        # to a retired pinned id -- the credential would test healthy and then fail
        # in production.
        model = model or resolved_model(self.spec)
        key_pairs = self._keys()
        if self.spec.requires_key and not any(k for _, k in key_pairs):
            return ModelResponse(
                self.name, model, ok=False,
                error=f"no API key in ${self.spec.env_key}",
            )
        if not model:
            return ModelResponse(self.name, "", ok=False,
                                 error="no model id configured for this provider")
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        body: dict = {"model": model, "messages": messages}
        if json_schema is not None:
            # Most OpenAI-compatible providers accept this; a provider that does
            # not will reject the request and the caller sees a real error rather
            # than a silently-unstructured answer.
            body["response_format"] = {"type": "json_object"}
            body["messages"] = messages + [{
                "role": "system",
                "content": "Reply with a single JSON object matching this schema: "
                           + json.dumps(json_schema),
            }]

        url = self.spec.base_url.rstrip("/") + "/chat/completions"
        data = json.dumps(body).encode("utf-8")
        pairs = self._keys()
        models = [model] + [m for m in candidate_models(self.spec) if m != model]
        start = time.monotonic()
        last_error = ""
        # Keys first, then the next model id: a rejected key is a credential
        # problem for every model, while a retired model id is a model problem
        # for every key.
        agent = user_agent()
        for key_name, key in pairs:
            headers = {"Content-Type": "application/json", "User-Agent": agent}
            if key:
                headers["Authorization"] = f"Bearer {key}"
            key_rejected = False
            for candidate in models:
                attempt = 0
                while attempt <= max_retries:
                    req = urllib.request.Request(url, data=data, headers=headers,
                                                 method="POST")
                    if candidate != model:
                        # The body carries the model id; rebuild it for a fallback.
                        body["model"] = candidate
                        if json_schema is not None:
                            body["messages"] = messages + [{
                                "role": "system",
                                "content": "Reply with a single JSON object matching "
                                           "this schema: " + json.dumps(json_schema),
                            }]
                        data = json.dumps(body).encode("utf-8")
                        req = urllib.request.Request(url, data=data, headers=headers,
                                                     method="POST")
                    try:
                        with urllib.request.urlopen(req, timeout=timeout) as resp:
                            payload = json.loads(resp.read().decode("utf-8"))
                        text, usage = self._extract(payload)
                        structured = None
                        if json_schema is not None:
                            try:
                                structured = json.loads(text)
                            except json.JSONDecodeError as exc:
                                return ModelResponse(
                                    self.name, candidate, text=text, ok=False,
                                    error="provider returned non-JSON for a JSON "
                                          f"request: {exc}",
                                    latency_ms=(time.monotonic() - start) * 1000,
                                    retries=attempt, raw_status=200,
                                )
                        self.last_key_name = key_name
                        return ModelResponse(
                            self.name, candidate, text=text, structured=structured,
                            ok=True, latency_ms=(time.monotonic() - start) * 1000,
                            prompt_tokens=usage.get("prompt_tokens", 0),
                            completion_tokens=usage.get("completion_tokens", 0),
                            retries=attempt, raw_status=200,
                        )
                    except urllib.error.HTTPError as exc:
                        status = exc.code
                        detail = ""
                        try:
                            detail = exc.read().decode("utf-8")[:400]
                        except Exception:  # pragma: no cover - body unreadable
                            pass
                        last_error = f"HTTP {status}: {detail}"
                        if status in (401, 403):
                            # A rejected key fails for every model id, so leave the
                            # whole model loop and try the next key.
                            key_rejected = True
                            break
                        if status == 404 and "model" in detail.lower():
                            break  # this model id is retired; try the next model
                        if status == 429 or 500 <= status < 600:
                            retry_after = (exc.headers.get("Retry-After")
                                           if exc.headers else None)
                            attempt += 1
                            if attempt <= max_retries:
                                time.sleep(self._backoff(attempt, retry_after))
                                continue
                        return ModelResponse(
                            self.name, candidate, ok=False, error=last_error,
                            latency_ms=(time.monotonic() - start) * 1000,
                            retries=attempt, raw_status=status,
                        )
                    except (urllib.error.URLError, TimeoutError, OSError) as exc:
                        last_error = f"{type(exc).__name__}: {exc}"
                        attempt += 1
                        if attempt <= max_retries:
                            time.sleep(self._backoff(attempt, None))
                            continue
                        # Exhausted retries: try the next model id (a retired or
                        # cold model is a model problem), then the next key.
                        break
                if key_rejected:
                    break
        return ModelResponse(self.name, model, ok=False,
                             error=last_error or "unknown")

    @staticmethod
    def _backoff(attempt: int, retry_after: Optional[str]) -> float:
        if retry_after:
            try:
                return min(float(retry_after), 30.0)
            except ValueError:
                pass
        return min(2.0 ** (attempt - 1), 8.0)

    @staticmethod
    def _extract(payload: dict) -> tuple[str, dict]:
        choices = payload.get("choices") or []
        text = ""
        if choices:
            msg = choices[0].get("message") or {}
            text = msg.get("content") or choices[0].get("text") or ""
        return text, payload.get("usage") or {}

    def health(self, *, timeout: int = 0) -> HealthResult:
        timeout = timeout or getattr(self.spec, "probe_timeout", 30) or 30
        key = self._api_key()
        if self.spec.requires_key and not key:
            return HealthResult(self.name, False,
                                f"no API key in ${self.spec.env_key}",
                                requires_key=True, key_present=False)
        start = time.monotonic()
        # A 1-token completion is the least-privilege liveness probe: it proves
        # the key, the model id, and the endpoint all work.
        resp = self.complete("ping", model=resolved_model(self.spec), timeout=timeout,
                             max_retries=0)
        latency = (time.monotonic() - start) * 1000
        detail = "reachable" if resp.ok else resp.error
        if resp.ok:
            detail = f"reachable as {resp.model}"
            if getattr(self, "last_key_name", ""):
                detail += f" (key ${self.last_key_name})"
        return HealthResult(self.name, resp.ok, detail,
                            latency_ms=latency, requires_key=self.spec.requires_key,
                            key_present=bool(key), model=resp.model if resp.ok else "")


# --------------------------------------------------------------------------- #
# Local-only provider (no network; zero-provider mode)
# --------------------------------------------------------------------------- #

class LocalProvider:
    """A deterministic, **offline** analyst. No network, no model weights.

    It exists so zero-provider mode is real rather than a stub: the router can
    always fall back to it, and CONFIDENTIAL/SECRET research is confined here by
    default. It is a rule-based summariser, not a language model, and every
    response is marked ``simulated=True`` so it is never mistaken for one.
    """

    name = "local"

    def __init__(self) -> None:
        # Record what was actually delivered, so a test can verify the local
        # fallback received the canonical role prompt (not a substitute).
        self.calls: list[dict] = []

    def complete(
        self, prompt: str, *, model: str = "", system: str = "",
        json_schema: Optional[dict] = None, timeout: int = 60,
        max_retries: int = 2,
    ) -> ModelResponse:
        start = time.monotonic()
        self.calls.append({"prompt": prompt, "model": model, "system": system,
                           "json_schema": json_schema})
        text = self._analyse(prompt, system)
        structured = None
        if json_schema is not None:
            structured = {"local_summary": text, "role": system[:80]}
        return ModelResponse(
            self.name, model or "local-rulebased", text=text, structured=structured,
            ok=True, latency_ms=(time.monotonic() - start) * 1000, simulated=True,
        )

    @staticmethod
    def _analyse(prompt: str, system: str) -> str:
        words = [w for w in prompt.split() if len(w) > 3]
        head = " ".join(words[:20])
        return (
            "LOCAL (offline, rule-based) analysis -- not a language model. "
            f"Role: {system[:60] or 'unspecified'}. "
            f"Input summary ({len(prompt)} chars): {head}... "
            "This offline engine produces structure only; it cannot reason about "
            "novel semantics. Configure an external provider for deeper analysis."
        )

    def health(self, *, timeout: int = 15) -> HealthResult:
        return HealthResult(self.name, True, "local engine always available",
                            requires_key=False, key_present=True)


# --------------------------------------------------------------------------- #
# Mock provider (tests; always labelled simulated)
# --------------------------------------------------------------------------- #

class MockProvider:
    """A scripted provider for tests. Every response is ``simulated=True``.

    ``responses`` may be a list (returned in order, then repeated) or a callable
    ``(prompt, model) -> str``. ``fail_times`` makes the first N calls fail, so
    retry and failure-recovery paths are exercised against real code.
    """

    def __init__(self, name: str = "mock", *, responses=None, fail_times: int = 0,
                 error: str = "simulated failure", healthy: bool = True) -> None:
        self.name = name
        self._responses = responses if responses is not None else ["{}"]
        self._fail_times = fail_times
        self._error = error
        self._healthy = healthy
        # (prompt, model) kept for backwards compatibility; ``calls_detail``
        # additionally records the exact system prompt and schema sent, so a test
        # can verify what the model actually received rather than what was passed.
        self.calls: list[tuple[str, str]] = []
        self.calls_detail: list[dict] = []

    def _next(self, prompt: str, model: str) -> str:
        if callable(self._responses):
            return self._responses(prompt, model)
        idx = min(len(self.calls), len(self._responses) - 1)
        return self._responses[idx]

    def complete(
        self, prompt: str, *, model: str = "", system: str = "",
        json_schema: Optional[dict] = None, timeout: int = 60,
        max_retries: int = 2,
    ) -> ModelResponse:
        self.calls.append((prompt, model))
        self.calls_detail.append({"prompt": prompt, "model": model, "system": system,
                                  "json_schema": json_schema})
        if len(self.calls) <= self._fail_times:
            return ModelResponse(self.name, model or "mock-model", ok=False,
                                 error=self._error, simulated=True)
        text = self._next(prompt, model)
        structured = None
        if json_schema is not None:
            try:
                structured = json.loads(text)
            except json.JSONDecodeError:
                return ModelResponse(self.name, model or "mock-model", text=text,
                                     ok=False, error="mock returned non-JSON",
                                     simulated=True)
        return ModelResponse(self.name, model or "mock-model", text=text,
                             structured=structured, ok=True, simulated=True)

    def health(self, *, timeout: int = 15) -> HealthResult:
        return HealthResult(self.name, self._healthy,
                            "mock healthy" if self._healthy else "mock unhealthy",
                            requires_key=False, key_present=True)
