"""Run the model behind a conjecture, in an authorised execution context.

``lessons plan`` says which model could falsify a conjecture. This runs that model
and its guarded twin so an operator knows whether the model itself is sound before
trusting a silent result.

What a status means, exactly:

* ``MODEL_FIRES`` -- the model's attacker path reaches the invariant break and the
  guarded twin holds. The *model* is sound; the target is still unproven.
* ``MODEL_SILENT`` -- the model found nothing at this bound. That is not a proof
  of safety, and it is not a result about the target.
* ``MODEL_UNGUARDED`` -- the guarded twin broke. The corpus has a defect; no
  result from that pair is usable until it is fixed.
* ``UNMODELLED`` -- no executable model exists for the class.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..invariants import FuzzConfig, StatefulFuzzer, make_target
from ..toolchain.enforce import self_test_authority
from .plan import Plan

MODEL_FIRES = "MODEL_FIRES"
MODEL_SILENT = "MODEL_SILENT"
MODEL_UNGUARDED = "MODEL_UNGUARDED"
UNMODELLED = "UNMODELLED"
ERROR = "ERROR"


@dataclass
class ModelRun:
    category: str
    vulnerable: str
    guarded: str
    status: str
    detail: str = ""

    def to_dict(self) -> dict:
        return {"category": self.category, "vulnerable": self.vulnerable,
                "guarded": self.guarded, "status": self.status,
                "detail": self.detail}


def _run(name: str, runs: int, steps: int, seed: int):
    with self_test_authority(f"lessons model self-test: {name}"):
        fuzzer = StatefulFuzzer(make_target(name),
                                FuzzConfig(runs=runs, steps_per_run=steps, seed=seed))
        return fuzzer.run()


def exercise(plan: Plan, *, runs: int = 10, steps: int = 8, seed: int = 0) -> list[ModelRun]:
    """Run each distinct model pair the plan names, once."""
    out: list[ModelRun] = []
    done: set[str] = set()
    for conjecture in plan.conjectures:
        if not conjecture.category or conjecture.category in done:
            continue
        done.add(conjecture.category)
        if not conjecture.model:
            out.append(ModelRun(conjecture.category, "", "", UNMODELLED,
                                "no executable model for this class"))
            continue
        try:
            vulnerable = _run(conjecture.model, runs, steps, seed)
            guarded = _run(conjecture.guarded, runs, steps, seed) if conjecture.guarded else None
        except Exception as exc:  # a model that cannot run is a corpus error, reported
            out.append(ModelRun(conjecture.category, conjecture.model,
                                conjecture.guarded, ERROR, f"{type(exc).__name__}: {exc}"))
            continue
        fired = any(getattr(f, "reachable_by_attacker", False) for f in vulnerable.failures)
        held = not guarded.failures if guarded is not None else None
        invariant = next((getattr(f, "invariant", "") for f in vulnerable.failures), "")
        if fired and held is False:
            out.append(ModelRun(conjecture.category, conjecture.model,
                                conjecture.guarded, MODEL_UNGUARDED,
                                "the guarded twin broke too; the pair is defective"))
        elif fired and held:
            out.append(ModelRun(conjecture.category, conjecture.model,
                                conjecture.guarded, MODEL_FIRES, invariant))
        elif fired:
            out.append(ModelRun(conjecture.category, conjecture.model,
                                conjecture.guarded, MODEL_FIRES,
                                f"{invariant} (no guarded twin to compare)"))
        else:
            out.append(ModelRun(conjecture.category, conjecture.model,
                                conjecture.guarded, MODEL_SILENT,
                                "no attacker-reachable break at this bound"))
    return out


def render(runs: list[ModelRun]) -> str:
    if not runs:
        return "no modelled conjecture to exercise"
    lines = [f"model self-test: {len(runs)} class(es)"]
    for run in runs:
        lines.append(f"  [{run.status:14}] {run.category:26} "
                     f"{run.vulnerable or '-'} / {run.guarded or '-'}")
        if run.detail:
            lines.append(f"      {run.detail}")
    lines.append("A model firing says the model works. It says nothing about the target.")
    return "\n".join(lines)
