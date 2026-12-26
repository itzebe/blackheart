"""Turn a mission into a deterministic job DAG.

The planner is deliberately small: it names the units, their engines and their
dependencies, and refuses a plan with a duplicate dedupe key. It never decides
whether a unit is allowed to run -- that is the unit's own gate -- and it never
runs a unit itself.
"""

from __future__ import annotations

from ..assurance.portfolio import STRATEGIES
from .model import CrewConfig, CrewError, CrewPlan, UnitRole, UnitSpec


def plan_mission(config: CrewConfig) -> CrewPlan:
    """Build the DAG for a registry target or a source tree.

    A registry target fans out **one search unit per strategy** (they share no
    state and can run at the same time), then joins on a **challenge** unit -- which
    attacks every producer's hypothesis and can reject it -- then a single verifier
    and a reporter. A source tree runs intake and scan in parallel, models the
    surface, searches every modelled contract, challenges, verifies, and reports.

    The challenge unit sits *before* the verifier on purpose: a falsified
    hypothesis never reaches verification, and a challenge that confirms
    something still does not verify it (only a distinct engine's reproduction can).
    """
    units: list[UnitSpec]
    if config.kind == "registry":
        units = [UnitSpec("recon", UnitRole.RECON, "invariants.registry.make_target")]
        search_names: list[str] = []
        for strategy in config.strategies:
            if strategy not in STRATEGIES:
                raise CrewError(
                    f"unknown search strategy {strategy!r}; "
                    f"choose from {', '.join(STRATEGIES)}"
                )
            name = f"search:{strategy}"
            search_names.append(name)
            units.append(UnitSpec(
                name, UnitRole.SEARCH, f"hunt:{strategy}", depends_on=("recon",),
            ))
        units.append(UnitSpec(
            "challenge", UnitRole.CHALLENGE, "crew.debate",
            depends_on=tuple(search_names), challenged=tuple(search_names),
        ))
        units.append(UnitSpec(
            "verify", UnitRole.VERIFY, "statespace.verify",
            depends_on=(*search_names, "challenge"),
        ))
        units.append(UnitSpec(
            "report", UnitRole.REPORT, "crew.report", depends_on=("verify",),
        ))
    else:
        units = [
            UnitSpec("intake", UnitRole.INTAKE, "intake"),
            UnitSpec("scan", UnitRole.SCAN, "scan.scan_tree"),
            UnitSpec("model", UnitRole.MODEL, "ingest.synthesize",
                     depends_on=("intake",)),
            UnitSpec("search", UnitRole.SEARCH, "assurance.certify",
                     depends_on=("model",)),
            UnitSpec("challenge", UnitRole.CHALLENGE, "crew.debate",
                     depends_on=("search",), challenged=("search",)),
            UnitSpec("verify", UnitRole.VERIFY, "statespace.verify",
                     depends_on=("search", "challenge")),
            UnitSpec("report", UnitRole.REPORT, "crew.report",
                     depends_on=("verify", "scan")),
        ]

    seen: set[str] = set()
    for spec in units:
        if spec.dedupe_key in seen:
            raise CrewError(f"duplicate unit {spec.dedupe_key!r} in the plan")
        seen.add(spec.dedupe_key)
    known = {u.name for u in units}
    for spec in units:
        missing = [d for d in spec.depends_on if d not in known]
        if missing:
            raise CrewError(
                f"unit {spec.name!r} depends on unknown unit(s): {', '.join(missing)}"
            )
    return CrewPlan(mission=config.mission, kind=config.kind, units=units)
