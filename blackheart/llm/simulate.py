"""Deterministic local simulation (mission Part 11).

When no external provider is configured, BLACKHEART must still run end to end.
:class:`SimulatedProvider` produces *deterministic*, clearly-marked responses so
the orchestration, routing, memory, and benchmark machinery can be exercised
without a network.

Honesty rules (mission Part 11, Engineering Constitution §3):

  * every response is marked ``simulated=True`` and its ``provider`` is
    ``"simulated"`` -- it can never be mistaken for a real model call;
  * a simulated response is a pure function of the request (same input -> same
    output), so a demonstration is reproducible;
  * the default handlers emit *schema-shaped* content (a JSON hypothesis, a JSON
    challenge) so they are useful for wiring tests, but they are fixtures, not
    model reasoning -- the report must say so.

A caller can register a scripted handler for a role to drive a specific scenario
(e.g. a challenger that disagrees), and can register per-(provider,model) canned
replies to test fallback.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Callable, Optional

from .models import ChatMessage, LLMRequest, LLMResponse, Usage

Handler = Callable[[LLMRequest, str], str]


@dataclass
class SimulatedProvider:
    """Deterministic response generator keyed by research role."""

    handlers: dict[str, Handler] = field(default_factory=dict)
    name: str = "simulated"

    def __post_init__(self) -> None:
        if not self.handlers:
            self.handlers = dict(DEFAULT_HANDLERS)

    def register(self, role: str, handler: Handler) -> None:
        self.handlers[role] = handler

    def complete(self, request: LLMRequest, role: str = "") -> LLMResponse:
        handler = self.handlers.get(role, _generic)
        content = handler(request, role)
        seed = hashlib.sha256(
            (role + "\x00" + request.prompt_text()).encode("utf-8")
        ).hexdigest()[:8]
        # Deterministic pseudo-usage so accounting/benchmarks have numbers to sum.
        prompt_tokens = max(1, len(request.prompt_text()) // 4)
        completion_tokens = max(1, len(content) // 4)
        parsed = None
        if request.json_mode and content:
            from .jsonutil import try_parse_json

            parsed = try_parse_json(content)
        return LLMResponse(
            content=content,
            provider=self.name,
            model=request.model or "simulated-model",
            usage=Usage(prompt_tokens, completion_tokens, prompt_tokens + completion_tokens),
            latency_s=0.0,
            parsed=parsed,
            finish_reason="stop",
            simulated=True,
            raw={"seed": seed, "role": role},
        )


def _generic(request: LLMRequest, role: str) -> str:
    return (
        f"[SIMULATED:{role or 'generic'}] deterministic fixture response. "
        "No external model was contacted. This text is produced by "
        "blackheart.llm.simulate and must not be reported as a real model result."
    )


def _hypothesis_handler(request: LLMRequest, role: str) -> str:
    """Emit a schema-shaped hypothesis so wiring tests have something to parse."""
    import json

    return json.dumps({
        "hypotheses": [
            {
                "id": "SIM-H1",
                "class": "accounting-manipulation",
                "component": "vault",
                "statement": "SIMULATED hypothesis: a direct token transfer can break the "
                             "internal share accounting invariant.",
                "invariant": "totalAssets == tracked balance",
                "falsification_criteria": "a direct transfer does not change redeemable value",
                "impact": "denial of service on withdrawals",
                "confidence": "low",
            }
        ],
        "simulated": True,
    })


def _challenge_handler(request: LLMRequest, role: str) -> str:
    """Emit a schema-shaped adversarial challenge."""
    import json

    return json.dumps({
        "verdict": "CHALLENGED",
        "reasons": [
            "SIMULATED challenge: the claimed impact may be recoverable by an admin action.",
        ],
        "missing_prerequisites": ["attacker needs an existing deposit"],
        "benign_explanations": ["documented emergency pause"],
        "simulated": True,
    })


def _review_handler(request: LLMRequest, role: str) -> str:
    import json

    return json.dumps({
        "verdict": "NEEDS_MORE_EVIDENCE",
        "notes": ["SIMULATED review: reproduce the invariant break in the local harness."],
        "simulated": True,
    })


DEFAULT_HANDLERS: dict[str, Handler] = {
    "hypothesis-generator": _hypothesis_handler,
    "false-positive-challenger": _challenge_handler,
    "independent-adversarial-reviewer": _challenge_handler,
    "evidence-and-report-reviewer": _review_handler,
}
