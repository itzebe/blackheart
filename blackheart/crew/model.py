"""The crew's data model: a bounded unit, its plan, and the honest result.

A crew is *one supervisor and many bounded units*. The unit contract is the
thing that makes it safe to run several at once: a role, an engine it may call,
the units it depends on, one dedupe key, and a result that is returned verbatim.
Nothing here runs anything; the supervisor and the units do.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class UnitRole(str, Enum):
    """What a unit is for. The role selects the engine and the prompt."""

    RECON = "recon"
    INTAKE = "intake"
    SCAN = "scan"
    MODEL = "model"
    SEARCH = "search"
    CHALLENGE = "challenge"
    VERIFY = "verify"
    REPORT = "report"


class UnitStatus(str, Enum):
    RAN = "RAN"
    SKIPPED = "SKIPPED"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"


@dataclass(frozen=True)
class Hypothesis:
    """A producer's claim, in the form another unit can attack.

    A hypothesis is deliberately narrower than a finding: it names the invariant,
    the sequence that is supposed to break it, who acted, which engine produced
    it, and -- importantly -- what it does **not** prove. That last field is what
    makes an exchange honest: a search unit that never claims deployment
    truth cannot be read as if it had.
    """

    claim: str
    invariant: str
    witness: tuple[dict, ...] = ()
    actor: str = ""
    engine: str = ""
    evidence: tuple[str, ...] = ()
    not_proved: tuple[str, ...] = ()
    open_questions: tuple[str, ...] = ()

    @property
    def fingerprint(self) -> str:
        """A stable identity: the same claim on the same sequence is one job."""
        import hashlib
        import json

        body = json.dumps({"invariant": self.invariant,
                           "witness": [dict(step) for step in self.witness]},
                          sort_keys=True, default=str)
        return hashlib.sha256(body.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        return {
            "claim": self.claim,
            "invariant": self.invariant,
            "witness": [dict(step) for step in self.witness],
            "actor": self.actor,
            "engine": self.engine,
            "evidence": list(self.evidence),
            "not_proved": list(self.not_proved),
            "open_questions": list(self.open_questions),
            "fingerprint": self.fingerprint,
        }


@dataclass(frozen=True)
class UnitSpec:
    """One bounded job in the plan.

    ``dedupe_key`` is the unit's identity for deduplication: two units with the
    same key are the same job, and the planner refuses to create both. It is
    derived from the role and name unless the caller sets it explicitly.

    ``challenged`` names the units whose hypotheses a ``CHALLENGE`` unit must
    adjudicate. It is separate from ``depends_on`` only in intent: the dependency
    makes the hand-off possible, the field says what the unit is for.
    """

    name: str
    role: UnitRole
    engine: str
    depends_on: tuple[str, ...] = ()
    dedupe_key: str = ""
    challenged: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.dedupe_key:
            object.__setattr__(self, "dedupe_key", f"{self.role.value}:{self.name}")

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "role": self.role.value,
            "engine": self.engine,
            "depends_on": list(self.depends_on),
            "dedupe_key": self.dedupe_key,
            "challenged": list(self.challenged),
        }


@dataclass
class CrewConfig:
    """The mission and every budget the crew uses.

    Exactly one of ``target`` (an invariant-engine registry target) or
    ``source`` (a local source tree) must be set. The crew never invents scope:
    ``in_scope``/``authorization_gate_passed``/``scope_reference`` are passed to
    the verifier unchanged, and ``compatibility`` is the only execution
    authority a unit may inherit.
    """

    mission: str = ""
    target: str = ""
    source: str = ""
    strategies: tuple[str, ...] = ("exhaustive", "corpus", "random")
    depth: int = 3
    max_sequences: int = 100_000
    corpus_sequences: int = 4_000
    random_runs: int = 400
    profile: str = ""
    actor: str = ""
    control: str = ""
    workers: int = 4
    budget_turns: Optional[int] = None
    in_scope: Optional[bool] = None
    authorization_gate_passed: Optional[bool] = None
    scope_reference: str = ""
    compatibility: object = None
    audit_path: str = ""
    #: Verifier engine override. ``"evmworld"`` makes the verify unit run a bytecode
    #: reproduction spec on blackheart's own EVM -- a distinct engine from the
    #: declarative model, so a reproduction is an independent verification.
    engine: str = ""
    repro_spec: dict | None = None

    def __post_init__(self) -> None:
        if bool(self.target) == bool(self.source):
            raise ValueError("a crew needs exactly one of target= or source=")
        if not self.strategies:
            raise ValueError("a crew needs at least one search strategy")
        if self.source and self.control:
            raise ValueError(
                "control= is a registry guarded twin; a source tree has no "
                "control target"
            )

    @property
    def kind(self) -> str:
        return "registry" if self.target else "source"

    def to_dict(self) -> dict:
        return {
            "mission": self.mission,
            "kind": self.kind,
            "target": self.target,
            "source": self.source,
            "strategies": list(self.strategies),
            "depth": self.depth,
            "max_sequences": self.max_sequences,
            "corpus_sequences": self.corpus_sequences,
            "random_runs": self.random_runs,
            "profile": self.profile,
            "actor": self.actor,
            "control": self.control,
            "workers": self.workers,
            "budget_turns": self.budget_turns,
            "in_scope": self.in_scope,
            "authorization_gate_passed": self.authorization_gate_passed,
            "scope_reference": self.scope_reference,
            "audit_path": self.audit_path,
            "engine": self.engine,
        }


@dataclass
class CrewPlan:
    """The deterministic job DAG the supervisor executes."""

    mission: str
    kind: str
    units: list[UnitSpec]

    def unit(self, name: str) -> UnitSpec:
        for spec in self.units:
            if spec.name == name:
                return spec
        raise KeyError(name)

    def to_dict(self) -> dict:
        return {
            "mission": self.mission,
            "kind": self.kind,
            "units": [u.to_dict() for u in self.units],
        }


@dataclass
class UnitOutcome:
    """What one unit did, in the unit's own words.

    ``payload`` carries non-serialisable hand-off data between units (the model
    targets, the certified witnesses); it is deliberately excluded from
    :meth:`to_dict`, so the record that leaves the process is JSON only.
    """

    unit: str
    role: str
    engine: str
    status: str = UnitStatus.RAN.value
    summary: str = ""
    detail: dict = field(default_factory=dict)
    verdict: str = ""
    evidence: tuple[str, ...] = ()
    depends_on: tuple[str, ...] = ()
    #: The claim this unit hands to the next one, with what it does not prove.
    hypothesis: Optional[Hypothesis] = None
    #: Every hypothesis a producer raised (a search unit may raise several).
    hypotheses: tuple[Hypothesis, ...] = ()
    payload: Any = field(default=None, repr=False, compare=False)

    @property
    def ok(self) -> bool:
        return self.status == UnitStatus.RAN.value

    def to_dict(self) -> dict:
        return {
            "unit": self.unit,
            "role": self.role,
            "engine": self.engine,
            "status": self.status,
            "summary": self.summary,
            "detail": self.detail,
            "verdict": self.verdict,
            "evidence": list(self.evidence),
            "depends_on": list(self.depends_on),
            "hypothesis": self.hypothesis.to_dict() if self.hypothesis else None,
            "hypotheses": [h.to_dict() for h in self.hypotheses],
        }


@dataclass
class CrewResult:
    """The whole run: every unit's outcome and one honest verdict.

    The verdict is never stronger than the weakest unit allows:

    * ``BLOCKED`` -- a unit was blocked (scope, compatibility, intake);
    * ``INCOMPLETE`` -- a unit failed or was skipped (budget, dependency);
    * ``VERIFIED`` -- a separate verifier returned ``INDEPENDENTLY_VERIFIED``;
    * ``REPRODUCED`` -- a separate verifier reproduced the witness in a fresh
      instance, but no distinct engine was recorded (never called verified);
    * ``UNVERIFIED`` -- the search certified a witness but the verifier did not
      reproduce it;
    * ``LEADS_ONLY`` -- candidates, none certified;
    * ``NO_FINDINGS`` -- nothing within the declared budgets (not "clean").
    """

    mission: str
    target: str
    plan: CrewPlan
    outcomes: list[UnitOutcome]
    verdict: str
    verifier_results: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def ran(self) -> list[UnitOutcome]:
        return [o for o in self.outcomes if o.ok]

    @property
    def certified_count(self) -> int:
        total = 0
        for outcome in self.outcomes:
            total += int(outcome.detail.get("certified", 0) or 0)
            total += int(outcome.detail.get("violations", 0) or 0)
        return total

    @property
    def verified_findings(self) -> list[dict]:
        """Only the results a distinct engine independently verified."""
        return [v for v in self.verifier_results
                if v.get("disposition") == "INDEPENDENTLY_VERIFIED"]

    @property
    def verified_count(self) -> int:
        return len(self.verified_findings)

    @property
    def reproduced_count(self) -> int:
        return sum(1 for v in self.verifier_results
                   if v.get("disposition") == "REPRODUCED")

    @property
    def residual(self) -> dict:
        """What the crew could not see, and the ranked actions that would close it.

        A crew that stops without a verified finding knows *why*: a blocked unit, a
        skipped dependency, a lead nobody certified. The same reader every other
        engine uses turns the verdict into next actions, so the operator does not
        have to interpret `NO_FINDINGS` by hand.
        """
        if self.verified_count:
            return {}
        from ..pursuit import residual_for_status

        action = self.plan.units[0].name if self.plan.units else ""
        return residual_for_status(
            self.verdict, action,
            notes=[f"{len(self.ran)}/{len(self.outcomes)} unit(s) ran"],
        ).to_dict()

    def to_dict(self) -> dict:
        return {
            "mission": self.mission,
            "target": self.target,
            "verdict": self.verdict,
            "counts": {
                "units": len(self.outcomes),
                "ran": len(self.ran),
                "certified": self.certified_count,
                "verified": self.verified_count,
                "reproduced": self.reproduced_count,
            },
            "plan": self.plan.to_dict(),
            "outcomes": [o.to_dict() for o in self.outcomes],
            "verifier_results": list(self.verifier_results),
            "residual": self.residual,
            "notes": list(self.notes),
        }


class CrewError(RuntimeError):
    """A plan or dispatch error the caller must see, not a silent skip."""
