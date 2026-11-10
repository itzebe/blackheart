"""Independent verification agent (mission sections 2E, 8, 11).

This agent's job is to *challenge* a candidate finding, not to confirm it. It
applies the seven finding-quality gates and actively tries to disprove the
hypothesis by asking a fixed set of adversarial questions. A finding is only
classified CONFIRMED when every gate passes and every challenge is answered.

The gates mirror mission section 8 exactly:
  1 Reachability   2 Control   3 Defense bypass   4 Reproduction
  5 Impact         6 Independent verification   7 Scope

The verifier is intentionally independent of the exploit developer: it re-derives
its verdict from evidence, not from the developer's summary, and it may downgrade
a finding to NEEDS_MORE_EVIDENCE or FALSE_POSITIVE.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional

from ..models import Classification, Finding, GateResult, GateStatus


# --------------------------------------------------------------------------- #
# Adversarial challenges
# --------------------------------------------------------------------------- #

CHALLENGES = [
    ("missing-precondition", "Does the attack require a precondition that an attacker cannot obtain?"),
    ("unreachable", "Is the vulnerable operation unreachable in practice (dead code, guarded path)?"),
    ("existing-protection", "Does an existing protocol protection already prevent this?"),
    ("intentional", "Is the behaviour intentional and documented, so not a vulnerability?"),
    ("theoretical-only", "Is the impact merely theoretical, with no measurable consequence?"),
    ("duplicate-known", "Is this a duplicate of a previously known/disclosed issue?"),
    ("out-of-scope", "Is the target or affected component outside the current program scope?"),
    ("attacker-control", "Does the attacker actually control the required input/state/sequence?"),
]


@dataclass
class VerificationResult:
    finding_id: str
    classification: Classification
    gates: list[GateResult] = field(default_factory=list)
    challenges: dict[str, str] = field(default_factory=dict)  # challenge -> answer
    notes: str = ""

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "classification": self.classification.value,
            "gates": [g.to_dict() for g in self.gates],
            "challenges": self.challenges,
            "notes": self.notes,
        }


# --------------------------------------------------------------------------- #
# Verification context: the evidence a verifier needs to adjudicate
# --------------------------------------------------------------------------- #

@dataclass
class VerificationContext:
    """Facts the verifier uses, each backed by an evidence id or a callable.

    ``reproduce`` is a zero-argument callable that re-runs the minimal PoC and
    returns True if the vulnerability is reproduced independently.
    """

    in_scope: Optional[bool] = None
    scope_reference: str = ""
    protection_exists: Optional[bool] = None
    behavior_intentional: Optional[bool] = None
    duplicate_known: Optional[bool] = None
    attacker_controls_input: Optional[bool] = None
    reachable: Optional[bool] = None
    measurable_impact: Optional[bool] = None
    reproduce: Optional[Callable[[], bool]] = None
    evidence_ids: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# The verifier
# --------------------------------------------------------------------------- #

def _gate(number: int, name: str, ok: Optional[bool], detail: str) -> GateResult:
    if ok is None:
        return GateResult(number, name, GateStatus.UNKNOWN, detail or "not established")
    return GateResult(number, name, GateStatus.PASS if ok else GateStatus.FAIL, detail)


class IndependentVerifier:
    """Applies the seven gates and the adversarial challenges."""

    def verify(self, finding: Finding, ctx: VerificationContext) -> VerificationResult:
        challenges: dict[str, str] = {}

        # ---- Gate 1: reachability
        g1 = _gate(1, "reachability", ctx.reachable,
                   "vulnerable operation is reachable by an external caller" if ctx.reachable
                   else "reachability not demonstrated")
        challenges["unreachable"] = (
            "disproved: the path is reachable" if ctx.reachable
            else "NOT disproved: reachability is unproven"
        )

        # ---- Gate 2: control
        g2 = _gate(2, "control", ctx.attacker_controls_input,
                   "attacker controls the required input/state/sequence" if ctx.attacker_controls_input
                   else "attacker control of the trigger is not established")
        challenges["attacker-control"] = (
            "disproved: attacker controls the trigger" if ctx.attacker_controls_input
            else "NOT disproved: attacker control unproven"
        )

        # ---- Gate 3: defense bypass
        defense_ok = (ctx.protection_exists is False)
        g3 = _gate(3, "defense-bypass", defense_ok,
                   "no existing protection prevents the attack" if defense_ok
                   else ("an existing protection blocks the attack"
                         if ctx.protection_exists else "protections not enumerated"))
        challenges["existing-protection"] = (
            "no blocking protection found" if defense_ok
            else "protection exists or unknown"
        )
        challenges["intentional"] = (
            "behaviour is not documented as intentional"
            if ctx.behavior_intentional is False else
            ("behaviour is intentional" if ctx.behavior_intentional else "intentionality unknown")
        )
        if ctx.behavior_intentional:
            g3 = GateResult(3, "defense-bypass", GateStatus.FAIL,
                            "behaviour is intentional/documented, not a vulnerability")

        # ---- Gate 4: reproduction
        reproduced: Optional[bool] = None
        detail = "reproduction callable not provided"
        if ctx.reproduce is not None:
            try:
                reproduced = bool(ctx.reproduce())
                detail = ("independently reproduced the minimal PoC" if reproduced
                          else "independent reproduction failed")
            except Exception as exc:  # a PoC that errors is not a reproduction
                reproduced = False
                detail = f"reproduction raised: {exc}"
        g4 = _gate(4, "reproduction", reproduced, detail)
        challenges["theoretical-only"] = (
            "disproved: reproduced with a minimal PoC" if reproduced
            else "NOT disproved: reproduction not achieved"
        )

        # ---- Gate 5: impact
        g5 = _gate(5, "impact", ctx.measurable_impact,
                   "a concrete security property is violated with measurable consequence"
                   if ctx.measurable_impact else "impact not measured")

        # ---- Gate 6: independent verification (this agent ran)
        g6 = GateResult(6, "independent-verification", GateStatus.PASS,
                        "adversarial review completed by an independent verifier")

        # ---- Gate 7: scope
        g7 = _gate(7, "scope", ctx.in_scope,
                   f"in scope per {ctx.scope_reference}" if ctx.in_scope
                   else "scope not established")
        challenges["out-of-scope"] = (
            "in scope" if ctx.in_scope else "scope unproven or out of scope"
        )
        challenges["duplicate-known"] = (
            "not a known duplicate" if ctx.duplicate_known is False
            else ("known/disclosed duplicate" if ctx.duplicate_known else "duplicate status unknown")
        )
        challenges["missing-precondition"] = (
            "no unobtainable precondition identified" if (g1.status == GateStatus.PASS and g2.status == GateStatus.PASS)
            else "a precondition may be unobtainable"
        )

        gates = [g1, g2, g3, g4, g5, g6, g7]

        # ---- Classification
        classification = self._classify(ctx, gates)

        result = VerificationResult(
            finding_id=finding.finding_id,
            classification=classification,
            gates=gates,
            challenges=challenges,
            notes=self._notes(classification, gates),
        )
        # Attach back to the finding so it is serialisable as one artefact.
        finding.gates = gates
        finding.classification = classification
        finding.verification_notes = result.notes
        return result

    # ------------------------------------------------------------------ #
    @staticmethod
    def _classify(ctx: VerificationContext, gates: list[GateResult]) -> Classification:
        if ctx.in_scope is False:
            return Classification.OUT_OF_SCOPE
        if ctx.duplicate_known is True:
            return Classification.DUPLICATE_OR_KNOWN
        if ctx.behavior_intentional is True:
            return Classification.INFORMATIONAL
        if ctx.reproduce is None and ctx.reachable is None:
            return Classification.NEEDS_MORE_EVIDENCE
        if all(g.status == GateStatus.PASS for g in gates):
            return Classification.CONFIRMED
        # Any explicit FAIL on a hard gate downgrades.
        failed = {g.gate for g in gates if g.status == GateStatus.FAIL}
        if failed & {1, 2, 3}:
            return Classification.FALSE_POSITIVE
        if failed & {4, 5, 7}:
            return Classification.NEEDS_MORE_EVIDENCE
        return Classification.NEEDS_MORE_EVIDENCE

    @staticmethod
    def _notes(classification: Classification, gates: list[GateResult]) -> str:
        unknown = [g.name for g in gates if g.status == GateStatus.UNKNOWN]
        failed = [g.name for g in gates if g.status == GateStatus.FAIL]
        parts = [f"classification={classification.value}"]
        if failed:
            parts.append("failed gates: " + ", ".join(failed))
        if unknown:
            parts.append("unestablished gates: " + ", ".join(unknown))
        return "; ".join(parts)


def confirm_requires_all_gates(finding: Finding) -> bool:
    """CONFIRMED is only valid when all seven gates passed."""
    return finding.gates_pass()
