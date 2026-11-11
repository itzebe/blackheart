"""Intelligent model routing (mission Part 3).

The router decides *which model does which research job*, and why. It is not a
"pick the fastest" or "pick the most popular" policy. For a research role it
scores every candidate on:

  * **measured task performance** -- what this model actually achieved on the
    benchmark corpus for this role (mission Part 6). This dominates, and it is
    absent until a benchmark has run, in which case a documented *prior* is used
    and clearly labelled as unmeasured.
  * **capability** -- context window, tool/function calling, structured JSON.
  * **availability** -- is the provider configured and permitted by the mode.
  * **privacy** -- does the provider's classification ceiling allow this payload;
    a local provider is preferred for private material.
  * **free-tier quota / request limits** -- remaining budget headroom.
  * **latency** -- measured mean latency, a tie-breaker, never the driver.

Hard gates (a candidate that fails any is excluded, not merely down-scored):
mode/local-only, missing credential, privacy ceiling, a non-free provider unless
paid use was explicitly allowed, and an exhausted budget.

Fallback is ordered and loop-free: a provider is offered at most once per
request, and a *danger guard* ensures a dangerous operation (running an exploit
harness, executing a PoC) is never executed twice just because a provider failed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional

from .accounting import BudgetTracker
from .config import LLMConfig, load_config
from .models import DataClassification, ModelInfo, Role
from .providers import PROVIDERS, ProviderSpec, get_provider


# --------------------------------------------------------------------------- #
# Role requirements
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class RoleRequirement:
    role: str
    min_context: int
    needs_tools: bool = False
    needs_json: bool = True
    description: str = ""


ROLE_REQUIREMENTS: dict[str, RoleRequirement] = {
    Role.ARCHITECTURE_ANALYST.value: RoleRequirement(
        Role.ARCHITECTURE_ANALYST.value, 32000, description="map components and trust boundaries"),
    Role.THREAT_MODEL_ANALYST.value: RoleRequirement(
        Role.THREAT_MODEL_ANALYST.value, 32000, description="enumerate threats and assets"),
    Role.HYPOTHESIS_GENERATOR.value: RoleRequirement(
        Role.HYPOTHESIS_GENERATOR.value, 16000, needs_json=True,
        description="produce falsifiable hypotheses as JSON"),
    Role.SOURCE_INVESTIGATOR.value: RoleRequirement(
        Role.SOURCE_INVESTIGATOR.value, 128000, needs_tools=True,
        description="read large source trees"),
    Role.EXPLOIT_ASSISTANT.value: RoleRequirement(
        Role.EXPLOIT_ASSISTANT.value, 32000, needs_tools=True,
        description="draft PoC code (never executed by the model)"),
    Role.SMART_CONTRACT_AUDITOR.value: RoleRequirement(
        Role.SMART_CONTRACT_AUDITOR.value, 64000, needs_tools=True,
        description="audit Solidity for concrete classes"),
    Role.PROTOCOL_SECURITY_ANALYST.value: RoleRequirement(
        Role.PROTOCOL_SECURITY_ANALYST.value, 128000, needs_tools=True,
        description="reason about protocol invariants"),
    Role.ADVERSARIAL_REVIEWER.value: RoleRequirement(
        Role.ADVERSARIAL_REVIEWER.value, 32000, needs_json=True,
        description="independently attack a hypothesis"),
    Role.FALSE_POSITIVE_CHALLENGER.value: RoleRequirement(
        Role.FALSE_POSITIVE_CHALLENGER.value, 16000, needs_json=True,
        description="find benign explanations / missing prerequisites"),
    Role.NOVELTY_RESEARCHER.value: RoleRequirement(
        Role.NOVELTY_RESEARCHER.value, 32000, description="check prior art / duplicates"),
    Role.EVIDENCE_REVIEWER.value: RoleRequirement(
        Role.EVIDENCE_REVIEWER.value, 32000, needs_json=True,
        description="review evidence against the invariant"),
}


@dataclass
class RouteWeights:
    measured: float = 0.45
    capability: float = 0.25
    quota: float = 0.10
    latency: float = 0.10
    privacy: float = 0.10

    def to_dict(self) -> dict:
        return {
            "measured": self.measured, "capability": self.capability,
            "quota": self.quota, "latency": self.latency, "privacy": self.privacy,
        }


@dataclass
class Candidate:
    provider: str
    model: str
    info: ModelInfo
    score: float = 0.0
    parts: dict[str, float] = field(default_factory=dict)
    reason: str = ""
    excluded: str = ""

    def to_dict(self) -> dict:
        return {
            "provider": self.provider, "model": self.model, "score": round(self.score, 4),
            "parts": {k: round(v, 4) for k, v in self.parts.items()},
            "reason": self.reason, "excluded": self.excluded,
        }


@dataclass
class RoutingDecision:
    role: str
    provider: str
    model: str
    reason: str
    fallbacks: list[str] = field(default_factory=list)
    simulated: bool = False
    measured: bool = False

    def to_dict(self) -> dict:
        return {
            "role": self.role, "provider": self.provider, "model": self.model,
            "reason": self.reason, "fallbacks": self.fallbacks,
            "simulated": self.simulated, "measured": self.measured,
        }


# --------------------------------------------------------------------------- #
# Danger guard
# --------------------------------------------------------------------------- #

class DangerGuard:
    """Ensures a dangerous operation runs at most once per key.

    Fallback must never cause a *side-effecting* step -- executing an exploit
    harness, running a PoC, writing evidence -- to run twice. The guard caches the
    first result and, on a repeat, returns it with ``duplicate=True`` instead of
    re-running.
    """

    def __init__(self) -> None:
        self._done: dict[str, object] = {}

    def executed(self, key: str) -> bool:
        return key in self._done

    def execute_once(self, key: str, fn: Callable[[], object]) -> tuple[object, bool]:
        """Run ``fn`` once for ``key``; return (result, duplicate)."""
        if key in self._done:
            return self._done[key], True
        result = fn()
        self._done[key] = result
        return result, False


# --------------------------------------------------------------------------- #
# Router
# --------------------------------------------------------------------------- #

class ModelRouter:
    def __init__(
        self,
        config: Optional[LLMConfig] = None,
        *,
        benchmarks: Optional[dict] = None,
        budgets: Optional[BudgetTracker] = None,
        latency: Optional[dict] = None,
        weights: Optional[RouteWeights] = None,
        allow_paid: bool = False,
    ) -> None:
        self.config = config or load_config()
        # benchmarks: {"<provider>/<model>": {"role:role-name": accuracy, ...}}
        self.benchmarks = benchmarks or {}
        self.budgets = budgets or BudgetTracker()
        # latency: {"<provider>/<model>": mean_seconds}
        self.latency = latency or {}
        self.weights = weights or RouteWeights()
        self.allow_paid = allow_paid
        self.guard = DangerGuard()

    # ------------------------------------------------------------------ #
    def requirement(self, role: str) -> RoleRequirement:
        return ROLE_REQUIREMENTS.get(role, RoleRequirement(role, 16000))

    def _measured(self, provider: str, model: str, role: str) -> tuple[Optional[float], bool]:
        """Return (score, measured?). Unmeasured falls back to prior_quality."""
        key = f"{provider}/{model}"
        per_role = self.benchmarks.get(key, {}).get(f"role:{role}")
        if per_role is None:
            per_role = self.benchmarks.get(key, {}).get("overall")
        if per_role is not None:
            return float(per_role), True
        for spec in PROVIDERS:
            for info in spec.default_models:
                if info.provider == provider and info.model_id == model:
                    return info.prior_quality, False
        return 0.5, False

    def _capability(self, info: ModelInfo, req: RoleRequirement, context_tokens: int) -> tuple[float, str]:
        if info.context_window < max(req.min_context, context_tokens):
            return -1.0, (f"context window {info.context_window} < required "
                          f"{max(req.min_context, context_tokens)}")
        parts = []
        score = 1.0
        if req.needs_tools and not info.supports_tools:
            return -1.0, "role requires tool calling; model does not support it"
        if req.needs_json and not info.supports_json:
            score -= 0.3
            parts.append("no structured JSON")
        headroom = info.context_window / max(1, req.min_context)
        score *= min(1.0, 0.6 + 0.4 * min(headroom, 4) / 4)
        return max(0.0, score), ", ".join(parts) or "meets context and capability needs"

    def _quota(self, provider: str) -> tuple[float, str]:
        b = self.budgets.budget_for(provider)
        used = self.budgets.requests.get(provider, 0)
        if b.max_requests is None:
            return 1.0, "no request ceiling (local)"
        if used >= b.max_requests:
            return -1.0, "request budget exhausted"
        return max(0.0, 1.0 - used / b.max_requests), f"{used}/{b.max_requests} requests used"

    def _latency_score(self, provider: str, model: str) -> tuple[float, str]:
        key = f"{provider}/{model}"
        secs = self.latency.get(key)
        if secs is None:
            return 0.5, "latency unmeasured"
        # 0.5s -> ~1.0, 10s -> ~0.1
        return max(0.05, min(1.0, 1.0 / (1.0 + secs))), f"{secs:.2f}s mean"

    def _privacy(self, spec: ProviderSpec, classification: DataClassification) -> tuple[float, str]:
        if spec.name == "local":
            return 1.0, "local provider (no egress)"
        ceiling = DataClassification.coerce(self.config.ceiling_for(spec))
        if classification.rank > ceiling.rank:
            return -1.0, (f"ceiling '{ceiling.value}' < payload '{classification.value}'")
        return 0.6, f"ceiling '{ceiling.value}'"

    # ------------------------------------------------------------------ #
    def candidates(
        self, role: str, *, classification: DataClassification, context_tokens: int = 0,
    ) -> list[Candidate]:
        req = self.requirement(role)
        out: list[Candidate] = []
        for spec in PROVIDERS:
            is_local = spec.name == "local"
            if is_local:
                if not self.config.local_enabled():
                    continue
            else:
                if not self.config.external_providers_allowed():
                    continue
                if not self.config.is_configured(spec):
                    continue
                if not spec.free and not self.allow_paid:
                    continue
            for model_id in self.config.models_for(spec):
                info = self._info_for(spec, model_id)
                cand = Candidate(spec.name, model_id, info)
                # Hard gates first.
                priv_score, priv_reason = self._privacy(spec, classification)
                if priv_score < 0:
                    cand.excluded = f"privacy: {priv_reason}"
                    out.append(cand)
                    continue
                quota_score, quota_reason = self._quota(spec.name)
                if quota_score < 0:
                    cand.excluded = f"budget: {quota_reason}"
                    out.append(cand)
                    continue
                cap_score, cap_reason = self._capability(info, req, context_tokens)
                if cap_score < 0:
                    cand.excluded = f"capability: {cap_reason}"
                    out.append(cand)
                    continue
                measured, is_measured = self._measured(spec.name, model_id, role)
                lat_score, lat_reason = self._latency_score(spec.name, model_id)

                parts = {
                    "measured": measured,
                    "capability": cap_score,
                    "quota": quota_score,
                    "latency": lat_score,
                    "privacy": priv_score,
                }
                w = self.weights
                cand.score = (
                    w.measured * measured + w.capability * cap_score + w.quota * quota_score
                    + w.latency * lat_score + w.privacy * priv_score
                )
                cand.parts = parts
                cand.reason = (
                    f"{'measured' if is_measured else 'prior'} performance {measured:.2f}; "
                    f"capability {cap_score:.2f} ({cap_reason}); {quota_reason}; {lat_reason}; "
                    f"{priv_reason}"
                )
                out.append(cand)
        return out

    def _info_for(self, spec: ProviderSpec, model_id: str) -> ModelInfo:
        for info in spec.default_models:
            if info.model_id == model_id:
                return info
        # A configured model not in the catalogue: synthesise a conservative entry.
        return ModelInfo(provider=spec.name, model_id=model_id,
                         context_window=32768, supports_tools=False,
                         free=spec.free, cost_note="configured override; capability unverified",
                         prior_quality=0.5, notes="not in catalogue")

    # ------------------------------------------------------------------ #
    def route(
        self, role: str, *, classification: DataClassification = DataClassification.INTERNAL,
        context_tokens: int = 0, simulated_fallback: bool = True,
    ) -> RoutingDecision:
        """Pick the best model for ``role`` and describe the fallback chain."""
        cands = [c for c in self.candidates(role, classification=classification,
                                            context_tokens=context_tokens) if not c.excluded]
        cands.sort(key=lambda c: (-c.score, c.provider, c.model))
        if not cands:
            if simulated_fallback:
                return RoutingDecision(
                    role=role, provider="simulated", model="simulated-model",
                    reason=("no real provider is available/permitted for this role; "
                            "using the deterministic local simulation (no external model contacted)"),
                    fallbacks=[], simulated=True, measured=False,
                )
            raise RuntimeError(f"no provider available for role {role!r}")
        best = cands[0]
        fallbacks = [f"{c.provider}/{c.model}" for c in cands[1:6]]
        return RoutingDecision(
            role=role, provider=best.provider, model=best.model,
            reason=best.reason, fallbacks=fallbacks,
            simulated=False, measured="measured performance" in best.reason,
        )

    def explain(self, role: str, *, classification: DataClassification = DataClassification.INTERNAL,
                context_tokens: int = 0) -> dict:
        cands = self.candidates(role, classification=classification, context_tokens=context_tokens)
        cands.sort(key=lambda c: (-c.score, c.provider, c.model))
        chosen = next((c for c in cands if not c.excluded), None)
        return {
            "role": role,
            "requirement": {
                "min_context": self.requirement(role).min_context,
                "needs_tools": self.requirement(role).needs_tools,
                "needs_json": self.requirement(role).needs_json,
                "description": self.requirement(role).description,
            },
            "weights": self.weights.to_dict(),
            "chosen": chosen.to_dict() if chosen else None,
            "candidates": [c.to_dict() for c in cands],
        }
