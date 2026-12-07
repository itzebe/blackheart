"""The supervisor: run ready units concurrently, join, and aggregate honestly.

The supervisor owns three things and nothing else: the dependency waves, the
crew budget, and the one verdict. It never runs an engine itself -- a unit does
-- and it never upgrades a unit's result.
"""

from __future__ import annotations

from typing import Optional

from ..budget import Budget
from ..chainedlog import ChainedLog
from ..parallel import map_parallel
from .model import (
    CrewConfig,
    CrewError,
    CrewPlan,
    CrewResult,
    UnitOutcome,
    UnitStatus,
)
from .plan import plan_mission
from .units import UnitContext, run_unit


def run_crew(config: CrewConfig, *, plan: Optional[CrewPlan] = None) -> CrewResult:
    """Execute the mission's DAG and return one honest verdict."""
    plan = plan or plan_mission(config)
    budget = Budget(
        max_tokens=None,
        max_turns=config.budget_turns,
        reserve_tokens=0,
        reserve_turns=0,
    )
    audit = ChainedLog(config.audit_path) if config.audit_path else None
    outcomes: dict[str, UnitOutcome] = {}
    pending = {spec.name: spec for spec in plan.units}

    while pending:
        ready = [
            spec for spec in plan.units
            if spec.name in pending
            and all(dependency in outcomes for dependency in spec.depends_on)
        ]
        if not ready:
            raise CrewError(
                "the plan has a dependency cycle or a missing dependency: "
                + ", ".join(sorted(pending))
            )
        runnable = []
        for spec in ready:
            if not budget.can_start(turns=1):
                outcomes[spec.name] = UnitOutcome(
                    unit=spec.name, role=spec.role.value, engine=spec.engine,
                    status=UnitStatus.SKIPPED.value,
                    summary="budget exhausted before the unit could start",
                    depends_on=spec.depends_on,
                )
                pending.pop(spec.name)
                _audit(audit, spec.name, outcomes[spec.name])
                continue
            budget.charge_turn()
            runnable.append(spec)

        if runnable:
            context = UnitContext(config=config, outcomes=dict(outcomes))
            results = map_parallel(
                runnable,
                lambda spec: run_unit(spec, context),
                workers=config.workers,
            )
            for spec, result in zip(runnable, results):
                if result.ok:
                    outcome = result.value
                else:
                    outcome = UnitOutcome(
                        unit=spec.name, role=spec.role.value, engine=spec.engine,
                        status=UnitStatus.FAILED.value,
                        summary=result.error or "unit failed",
                        depends_on=spec.depends_on,
                    )
                outcomes[spec.name] = outcome
                pending.pop(spec.name)
                _audit(audit, spec.name, outcome)

    ordered = [outcomes[spec.name] for spec in plan.units]
    findings = _findings(ordered)
    verdict = _aggregate(ordered, findings)
    return CrewResult(
        mission=config.mission,
        target=config.target or config.source,
        plan=plan,
        outcomes=ordered,
        verdict=verdict,
        verifier_results=findings,
        notes=_notes(ordered, findings, verdict),
    )


def _audit(audit: Optional[ChainedLog], record_id: str, outcome: UnitOutcome) -> None:
    if audit is not None:
        audit.append(record_id, outcome.to_dict())


def _findings(outcomes: list[UnitOutcome]) -> list[dict]:
    report = next((o for o in outcomes if o.role == "report"), None)
    if report is None or not report.ok or not isinstance(report.payload, list):
        return []
    return report.payload


def _aggregate(outcomes: list[UnitOutcome], findings: list[dict]) -> str:
    if any(o.status == UnitStatus.BLOCKED.value for o in outcomes):
        return "BLOCKED"
    if any(o.status in (UnitStatus.FAILED.value, UnitStatus.SKIPPED.value)
           for o in outcomes):
        return "INCOMPLETE"
    if any(o.verdict in ("EMPTY", "INCOMPLETE", "UNMODELLED") for o in outcomes):
        return "INCOMPLETE"
    if any(f.get("disposition") == "INDEPENDENTLY_VERIFIED" for f in findings):
        return "VERIFIED"
    if any(f.get("disposition") == "REPRODUCED" for f in findings):
        return "REPRODUCED"
    if any(o.detail.get("certified") or o.detail.get("violations")
           for o in outcomes):
        return "UNVERIFIED"
    if any(o.detail.get("candidates") for o in outcomes):
        return "LEADS_ONLY"
    return "NO_FINDINGS"


def _notes(outcomes: list[UnitOutcome], findings: list[dict], verdict: str) -> list[str]:
    notes: list[str] = []
    if verdict == "REPRODUCED":
        notes.append(
            "A separate verifier unit reproduced the witness in a fresh instance, "
            "but no distinct engine was recorded, so it is not independently "
            "verified. This is a reproduced lead, not a confirmed finding."
        )
    if verdict == "VERIFIED":
        notes.append(
            "A separate verifier unit returned INDEPENDENTLY_VERIFIED. A crew "
            "verdict is still not a payable finding: eligibility is decided by "
            "the program's official policy at the bounty gate."
        )
    if verdict == "NO_FINDINGS":
        notes.append(
            "Nothing was found within the declared budgets. This is 'not found "
            "within budget', not a proof of absence."
        )
    if verdict in ("INCOMPLETE", "BLOCKED"):
        stuck = [f"{o.unit}={o.status}" for o in outcomes
                 if o.status in (UnitStatus.FAILED.value, UnitStatus.SKIPPED.value,
                                 UnitStatus.BLOCKED.value)
                 or o.verdict in ("EMPTY", "INCOMPLETE", "UNMODELLED")]
        if stuck:
            notes.append("The run is incomplete because: " + ", ".join(stuck) + ".")
    rejected = [f for f in findings if f.get("disposition") in
                ("REJECTED", "INSUFFICIENT_EVIDENCE")]
    if rejected:
        notes.append(
            f"{len(rejected)} witness(es) were rejected by the verifier "
            "(reachability, scope, control or reproduction); they are not findings."
        )
    notes.append(
        "Every unit runs an existing, tested engine; the crew adds ordering, "
        "budget and separation, not a new search engine."
    )
    return notes
