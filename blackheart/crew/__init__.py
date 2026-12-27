"""Mission crew: one supervisor, many bounded units.

A crew is a *composition layer*, not a search engine. The supervisor turns a
mission into a deterministic job DAG; each unit runs an existing, tested engine
behind a fixed contract (role, engine, dependencies, one dedupe key, a result
returned verbatim). The verifier is always a separate unit from the producer,
so no unit can confirm its own finding, and the aggregate verdict is never
stronger than the weakest unit allows.

Registry targets fan out one search unit per strategy (they run at the same
time); source trees run intake and scan in parallel, model the surface, search
every modelled contract, **challenge** the hypotheses, verify, and report.

The challenge unit (`crew/debate.py`) is the adversarial exchange: it attacks
each producer's hypothesis and may reject it outright, but it can never confirm
one -- corroboration requires a *recorded* reproduction in a distinct semantics
family, which is the verifier's job.
"""

from __future__ import annotations

from .model import (
    CrewConfig,
    CrewError,
    CrewPlan,
    CrewResult,
    Hypothesis,
    UnitOutcome,
    UnitRole,
    UnitSpec,
    UnitStatus,
)
from .units import UnitContext
from .plan import plan_mission
from .supervisor import run_crew

__all__ = [
    "CrewConfig",
    "CrewError",
    "CrewPlan",
    "CrewResult",
    "Hypothesis",
    "UnitContext",
    "UnitOutcome",
    "UnitRole",
    "UnitSpec",
    "UnitStatus",
    "plan_mission",
    "run_crew",
]
