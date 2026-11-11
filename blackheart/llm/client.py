"""The unified LLM client (mission Part 2).

One entry point -- :meth:`LLMClient.complete` -- that:

  * selects a provider (explicit, by model, or by a caller-supplied order),
  * enforces the privacy gate before anything leaves the machine (mission Part 9),
  * redacts credentials and refuses to send anything that still looks like a
    secret,
  * checks the provider budget,
  * retries transient failures with backoff and *falls back* to another provider
    on a rate limit or an outage,
  * never loops: a provider is visited at most once per request, and a
    non-retryable failure stops the chain,
  * accounts for every request (tokens, latency, outcome) and writes a scrubbed
    audit line,
  * and, when nothing real is available, returns a clearly-marked *simulated*
    response so the engine still runs with zero external providers.

The client is deliberately the only place that decides whether data may leave the
machine. Adapters just make calls.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional

from .accounting import AuditLog, Budget, BudgetTracker, UsageEvent, UsageLedger
from .adapter import ProviderAdapter, build_adapter
from .config import LLMConfig, load_config
from .models import (
    DataClassification,
    ErrorCategory,
    HealthStatus,
    LLMError,
    LLMRequest,
    LLMResponse,
)
from .providers import PROVIDERS, ProviderSpec, get_provider
from .redaction import assert_no_secrets, redact
from .simulate import SimulatedProvider
from .transport import Transport


@dataclass
class RoutingDecision:
    """Why a provider/model was chosen -- surfaced to the CLI and the audit."""

    provider: str
    model: str
    role: str
    reason: str
    fallbacks: list[str]
    simulated: bool = False

    def to_dict(self) -> dict:
        return {
            "provider": self.provider, "model": self.model, "role": self.role,
            "reason": self.reason, "fallbacks": self.fallbacks,
            "simulated": self.simulated,
        }


class LLMClient:
    """Provider-independent completion client."""

    def __init__(
        self,
        config: Optional[LLMConfig] = None,
        *,
        transport: Optional[Transport] = None,
        ledger: Optional[UsageLedger] = None,
        audit: Optional[AuditLog] = None,
        budgets: Optional[dict[str, Budget]] = None,
        allow_simulation: bool = True,
        simulated_provider: Optional[SimulatedProvider] = None,
    ) -> None:
        self.config = config or load_config()
        self.transport = transport
        self.ledger = ledger
        self.audit = audit
        # Budgets may come from the environment (conservative guards that sit
        # *below* the provider's free tier) or be passed explicitly.
        self.budgets = BudgetTracker(budgets or self._env_budgets())
        self.allow_simulation = allow_simulation
        self.simulator = simulated_provider or SimulatedProvider()
        self._adapters: dict[str, ProviderAdapter] = {}

    def _env_budgets(self) -> dict[str, Budget]:
        env = self.config.environ
        max_req = env.get("BLACKHEART_MAX_REQUESTS_PER_PROVIDER", "").strip()
        max_tok = env.get("BLACKHEART_MAX_TOKENS_PER_DAY", "").strip()
        if not max_req and not max_tok:
            return {}
        budget = Budget(
            max_requests=int(max_req) if max_req else Budget.max_requests,
            max_tokens=int(max_tok) if max_tok else Budget.max_tokens,
        )
        return {spec.name: budget for spec in PROVIDERS if spec.name != "local"}

    # ------------------------------------------------------------------ #
    # Adapters / providers
    # ------------------------------------------------------------------ #
    def adapter(self, spec: ProviderSpec) -> ProviderAdapter:
        if spec.name not in self._adapters:
            self._adapters[spec.name] = build_adapter(
                spec,
                api_key=self.config.api_key(spec),
                transport=self.transport,
                base_url=self.config.base_url(spec),
                account_id=self.config.account_id(spec),
                timeout=self.config.request_timeout,
            )
        return self._adapters[spec.name]

    def available_providers(self) -> list[ProviderSpec]:
        """Providers that are configured and permitted by the current mode.

        A local provider is always available; an external provider is available
        only when a credential is present and the mode allows egress.
        """
        out: list[ProviderSpec] = []
        for spec in PROVIDERS:
            if spec.name == "local":
                if self.config.local_enabled():
                    out.append(spec)
                continue
            if not self.config.external_providers_allowed():
                continue
            if self.config.is_configured(spec):
                out.append(spec)
        return out

    def health(self, *, include_unconfigured: bool = True) -> list[HealthStatus]:
        statuses: list[HealthStatus] = []
        for spec in PROVIDERS:
            if spec.name == "local":
                continue
            if not self.config.is_configured(spec):
                if include_unconfigured:
                    statuses.append(HealthStatus(
                        spec.name, available=False, configured=False,
                        detail=f"not configured ({spec.env_key or 'no key'})"))
                continue
            if not self.config.external_providers_allowed():
                statuses.append(HealthStatus(
                    spec.name, available=False, configured=True,
                    detail="blocked by local_only/local mode"))
                continue
            statuses.append(self.adapter(spec).health())
        return statuses

    # ------------------------------------------------------------------ #
    # Privacy gate
    # ------------------------------------------------------------------ #
    def _privacy_check(self, spec: ProviderSpec, classification: DataClassification) -> Optional[str]:
        """Return a refusal reason if this payload may not be sent, else None."""
        if spec.name == "local":
            return None
        if not self.config.external_providers_allowed():
            return "local_only/local mode forbids external transmission"
        ceiling = DataClassification.coerce(self.config.ceiling_for(spec))
        if classification.rank > ceiling.rank:
            return (f"classification '{classification.value}' exceeds the provider's "
                    f"ceiling '{ceiling.value}'")
        return None

    # ------------------------------------------------------------------ #
    # Completion
    # ------------------------------------------------------------------ #
    def complete(
        self,
        request: LLMRequest,
        *,
        role: str = "",
        provider: str = "",
        order: Optional[list[str]] = None,
    ) -> LLMResponse:
        """Run one completion with privacy, budget, retry, and fallback."""
        # 1. Redact the outgoing payload (on a copy) and refuse to send a residual
        #    secret. The caller's request is never mutated.
        from dataclasses import replace

        request = replace(request, messages=[
            replace(m, content=redact(m.content, extra_secrets=self.config.extra_secrets,
                                      environ=self.config.environ))
            for m in request.messages
        ])
        joined = request.prompt_text()
        try:
            assert_no_secrets(joined, context="outgoing prompt", environ=self.config.environ)
        except Exception as exc:  # SecretLeakError
            raise LLMError(ErrorCategory.PRIVACY_BLOCKED, str(exc),
                           provider=provider, model=request.model) from exc

        chain = self._candidate_chain(provider, request.model, order)
        visited: list[str] = []
        last_error: Optional[LLMError] = None

        for name in chain:
            if name in visited:
                continue
            visited.append(name)

            if name == "simulated":
                resp = self._simulate(request, role)
                self._account(resp, role, request.classification, ok=True)
                return resp

            spec = get_provider(name)
            refusal = self._privacy_check(spec, request.classification)
            if refusal:
                self._audit(spec.name, request.model, role, request.classification,
                            sent=False, reason=refusal, preview=joined)
                last_error = LLMError(ErrorCategory.PRIVACY_BLOCKED, refusal,
                                      provider=spec.name, model=request.model)
                continue

            try:
                self.budgets.check(spec.name)
            except Exception as exc:  # BudgetExceeded
                last_error = LLMError(ErrorCategory.RATE_LIMIT, str(exc), provider=spec.name)
                self._audit(spec.name, request.model, role, request.classification,
                            sent=False, reason=str(exc), preview=joined)
                continue

            model = request.model or self.config.models_for(spec)[0]
            call_req = self._with_model(request, model)
            self._audit(spec.name, model, role, request.classification,
                        sent=True, reason="", preview=joined)
            try:
                resp = self._call_with_retries(spec, call_req)
            except LLMError as exc:
                last_error = exc
                self._account_error(spec.name, model, role, request.classification, exc)
                # A non-retryable failure is a real error: do not fall back blindly.
                if not exc.retryable and exc.category != ErrorCategory.RATE_LIMIT:
                    raise
                continue  # retryable / rate-limited -> try the next provider
            self._account(resp, role, request.classification, ok=True)
            return resp

        # 2. Nothing real worked. Fall back to a clearly-marked simulation.
        if self.allow_simulation and not self.config.local_only:
            resp = self._simulate(request, role)
            self._account(resp, role, request.classification, ok=True)
            return resp
        if last_error is not None:
            raise last_error
        raise LLMError(ErrorCategory.UNAVAILABLE,
                       "no provider available and simulation is disabled",
                       provider=provider, model=request.model)

    # ------------------------------------------------------------------ #
    def _candidate_chain(self, provider: str, model: str, order: Optional[list[str]]) -> list[str]:
        if provider:
            return [provider]
        if order:
            return list(order)
        if model:
            for spec in self.available_providers():
                if model in self.config.models_for(spec) or model.startswith(spec.name + "/"):
                    return [spec.name]
        available = [s.name for s in self.available_providers()]
        # Prefer providers whose default models exist; append a simulation last.
        chain = available
        if not chain:
            chain = ["simulated"]
        return chain

    def _call_with_retries(self, spec: ProviderSpec, request: LLMRequest) -> LLMResponse:
        adapter = self.adapter(spec)
        attempts = 0
        delay = self.config.retry_backoff_s
        while True:
            attempts += 1
            try:
                resp = adapter.complete(request)
                resp.attempts = attempts
                self.budgets.charge(spec.name, resp.usage.total_tokens)
                return resp
            except LLMError as exc:
                # Only transient errors are retried on the *same* provider; a rate
                # limit is surfaced so the client can fall back instead.
                if exc.retryable and exc.category != ErrorCategory.RATE_LIMIT \
                        and attempts <= self.config.max_retries:
                    time.sleep(min(delay, 8.0))
                    delay *= 2
                    continue
                raise

    def _with_model(self, request: LLMRequest, model: str) -> LLMRequest:
        from dataclasses import replace

        return replace(request, model=model)

    def _simulate(self, request: LLMRequest, role: str) -> LLMResponse:
        resp = self.simulator.complete(request, role=role)
        resp.simulated = True
        return resp

    # ------------------------------------------------------------------ #
    # Accounting
    # ------------------------------------------------------------------ #
    def _account(self, resp: LLMResponse, role: str, classification: DataClassification,
                 *, ok: bool) -> None:
        if self.ledger is not None:
            self.ledger.record(UsageEvent(
                provider=resp.provider or "simulated", model=resp.model, role=role,
                prompt_tokens=resp.usage.prompt_tokens,
                completion_tokens=resp.usage.completion_tokens,
                total_tokens=resp.usage.total_tokens, latency_s=resp.latency_s,
                ok=ok, simulated=resp.simulated, attempts=resp.attempts,
                classification=classification.value,
            ))

    def _account_error(self, provider: str, model: str, role: str,
                       classification: DataClassification, exc: LLMError) -> None:
        if self.ledger is not None:
            self.ledger.record(UsageEvent(
                provider=provider, model=model, role=role, ok=False,
                error_category=exc.category.value, classification=classification.value,
            ))

    def _audit(self, provider: str, model: str, role: str,
               classification: DataClassification, *, sent: bool, reason: str,
               preview: str) -> None:
        if self.audit is not None:
            self.audit.record(provider=provider, model=model, role=role,
                              classification=classification.value, sent=sent,
                              reason=reason, preview=preview)

    # ------------------------------------------------------------------ #
    def usage_summary(self) -> dict:
        if self.ledger is None:
            return {"total_requests": 0, "note": "no ledger configured"}
        return self.ledger.summary()
