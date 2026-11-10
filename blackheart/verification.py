"""Independent verification agent.

Its job is to *challenge* every candidate finding, never to confirm it. It applies
the finding quality gates and records, for each, a verdict plus the reason. It also
runs the adversarial challenges from Section 2E: try to disprove, find missing
preconditions, show unreachability, find existing protections, check intent, judge
whether the impact is theoretical, look for duplicates, and confirm scope.

A finding is only promoted to CONFIRMED when every mandatory gate passes *and* the
challenges do not refute it. The agent is intentionally conservative: unknown facts
fail closed.
"""

from __future__ import annotations

from typing import Any, Callable

from .models import (
    CONFIRMED,
    FALSE_POSITIVE,
    INFORMATIONAL,
    NEEDS_MORE_EVIDENCE,
    OUT_OF_SCOPE,
    Finding,
)
from .util import utc_now

#: The seven quality gates (Section 8).
GATES = (
    "reachability",
    "control",
    "defense_bypass",
    "reproduction",
    "impact",
    "independent_verification",
    "scope",
)

#: Adversarial challenges the verifier applies (Section 2E).
CHALLENGES = (
    "disprove",
    "missing_preconditions",
    "unreachable",
    "existing_protection",
    "intentional_behavior",
    "theoretical_impact",
    "duplicate_or_known",
    "scope_check",
)


class VerificationResult(dict):
    """Dict subclass for convenience, but carries explicit helpers."""

    @property
    def passed(self) -> bool:
        return bool(self.get("confirmed"))


class Verifier:
    def __init__(self, challenge_handlers: dict[str, Callable[[Finding], tuple[bool, str]]] | None = None):
        self.challenge_handlers = challenge_handlers or {}

    def apply_gates(self, finding: Finding, gate_evidence: dict[str, Any]) -> Finding:
        """Fill ``finding.gates`` and ``finding.gate_notes`` from supplied evidence.

        ``gate_evidence`` maps gate name -> {"pass": bool, "note": str}. Missing gates
        default to fail (fail-closed).
        """
        gates: dict[str, bool] = {}
        notes: dict[str, str] = {}
        for gate in GATES:
            item = gate_evidence.get(gate, {})
            if isinstance(item, dict):
                passed = bool(item.get("pass", False))
                note = str(item.get("note", "no evidence supplied"))
            else:
                # A bare bool may come from a finding that was already normalised.
                passed = bool(item)
                note = str(finding.gate_notes.get(gate, "") or "no evidence supplied")
            gates[gate] = passed
            notes[gate] = note
        finding.gates = gates
        finding.gate_notes = notes
        finding.updated_at = utc_now()
        return finding

    def run_challenges(self, finding: Finding) -> dict[str, Any]:
        """Run every adversarial challenge; a challenge returning True means refuted."""
        results: list[dict[str, Any]] = []
        refuted = False
        for name in CHALLENGES:
            handler = self.challenge_handlers.get(name)
            if handler is None:
                results.append({"challenge": name, "refuted": False, "note": "not applicable / not run"})
                continue
            try:
                is_refuted, note = handler(finding)
            except Exception as exc:  # noqa: BLE001 - a broken challenge must not crash verification
                results.append(
                    {"challenge": name, "refuted": False, "note": f"challenge raised {type(exc).__name__}: {exc}"}
                )
                continue
            if is_refuted:
                refuted = True
            results.append({"challenge": name, "refuted": is_refuted, "note": note})
        return {"challenges": results, "refuted": refuted}

    def verify(self, finding: Finding) -> VerificationResult:
        """Decide the finding's classification from gates + challenges."""
        gates_pass = all(finding.gates.get(g, False) for g in GATES)
        challenges = self.run_challenges(finding)
        finding.verification = {"verified_at": utc_now(), **challenges}

        if not finding.gates:
            classification = NEEDS_MORE_EVIDENCE
            rationale = "no gate evidence recorded"
        elif challenges["refuted"]:
            classification = FALSE_POSITIVE
            rationale = "an independent challenge refuted the finding"
        elif finding.gates.get("scope", True) is False:
            classification = OUT_OF_SCOPE
            rationale = "affected asset or vulnerability class is out of scope"
        elif gates_pass:
            classification = CONFIRMED
            rationale = "all quality gates passed and no challenge refuted the finding"
        elif finding.gates.get("impact", False) and finding.gates.get("reproduction", False):
            classification = NEEDS_MORE_EVIDENCE
            rationale = "reproducible but some gates (reachability/control/defense) unresolved"
        else:
            classification = INFORMATIONAL
            rationale = "no demonstrated security impact"

        finding.classification = classification
        finding.updated_at = utc_now()
        return VerificationResult(
            finding_id=finding.finding_id,
            classification=classification,
            rationale=rationale,
            gates=finding.gates,
            challenges=challenges,
            confirmed=(classification == CONFIRMED),
        )

    def assert_confirmable(self, finding: Finding) -> None:
        """Raise if a finding is being reported as confirmed without full evidence."""
        if finding.classification == CONFIRMED and not all(finding.gates.get(g, False) for g in GATES):
            raise AssertionError(
                f"finding {finding.finding_id} marked CONFIRMED without all gates passing: "
                f"{finding.gate_summary()}"
            )
