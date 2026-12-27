"""Attack-class routing: what can *exercise* this class, and what only leads.

Target-type routing answers "can this engine read this tree". That is not the
question a research run has: it knows what it is looking for and needs to know
which engine can *reach* that class of bug. A rule matcher can lead on a missing
access control; only an engine that executes a sequence can exercise a
reentrancy, an oracle pump or an ordering defect.

Two rules are load-bearing:

* **The requirement is derived, not asserted.** The class ledger
  (:mod:`blackheart.invariants.coverage`) already states, per objective category,
  whether an executable vulnerable/guarded model exists and of what ``kind``. A
  class with a model is exercised by operations in sequence, so the engines that
  can exercise it are the execution-capable ones; a class with no model is
  reported as one no engine can exercise -- static engines may still *lead* on
  it, and the route says so. Nothing here invents a class, a kind or a model.
* **A skip names its reason.** An engine dropped for a class states the class,
  the capabilities the class needs and the capabilities the engine declares. An
  empty selection is never a clean result.

Measured recall refines the *order*, never the admission rule: when an
:class:`~blackheart.engines.bench.BenchResult` is supplied, an engine that has
demonstrably reported a class on the labelled corpus is ranked first for it, and
the route records the measurement. An engine with no measurement is not dropped
-- a small corpus cannot prove an engine blind.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Optional

from ..invariants import coverage as _coverage

#: Capabilities that execute a target: an operation sequence, a symbolic path, a
#: property campaign. A class with an executable model needs one of these.
EXECUTION_CAPABILITIES: frozenset[str] = frozenset({
    "symbolic-execution", "property-fuzzing", "sequence-fuzzing",
    "dynamic-analysis", "agentic-analysis",
})

#: Capabilities that read code and report a shape. They can *lead* on any class
#: and can only exercise a class whose evidence is static.
LEAD_CAPABILITIES: frozenset[str] = frozenset({
    "static-analysis", "rule-matching", "semantic-queries", "dataflow",
})


@dataclass(frozen=True)
class ClassRequirement:
    """What a class of bug needs from an engine, and where that need comes from."""

    attack_class: str
    modelled: bool
    kind: str
    required: frozenset[str]
    why: str

    def to_dict(self) -> dict:
        return {"attack_class": self.attack_class, "modelled": self.modelled,
                "kind": self.kind, "required": sorted(self.required),
                "why": self.why}


def requirement_for(attack_class: str) -> ClassRequirement:
    """The capability a class needs, derived from the class ledger.

    A modelled class names a ``Target``: the only evidence that breaks it is a
    sequence of operations, so the engines that can produce that evidence are the
    execution-capable ones. An unmodelled class has no such model, and the honest
    answer is that no engine can exercise it -- a static engine can still report
    the shape.
    """
    rows = {c.category: c for c in _coverage.coverage_report()}
    row = rows.get(attack_class)
    if row is None:
        return ClassRequirement(
            attack_class=attack_class, modelled=False, kind="", required=frozenset(),
            why=(f"{attack_class!r} is not an objective category in the class "
                 "ledger, so no engine requirement can be derived for it"),
        )
    if row.coverage is _coverage.Coverage.MODELLED:
        return ClassRequirement(
            attack_class=attack_class, modelled=True, kind=row.kind,
            required=EXECUTION_CAPABILITIES,
            why=(f"the class ledger models {attack_class!r} as kind {row.kind!r} "
                 "(an executable vulnerable/guarded pair), so breaking it needs a "
                 "sequence: one of " + ", ".join(sorted(EXECUTION_CAPABILITIES))),
        )
    return ClassRequirement(
        attack_class=attack_class, modelled=False, kind=row.kind,
        required=frozenset(),
        why=(f"the class ledger has no executable model for {attack_class!r} "
             f"({row.reason or 'unmodelled'}), so no engine can exercise it; a "
             "static engine can only lead"),
    )


@dataclass
class EngineRoute:
    """The routing decision, per class, with the reason for every engine."""

    requirement: Optional[ClassRequirement] = None
    selected: list = field(default_factory=list)          # adapters, in run order
    skipped: list = field(default_factory=list)           # SkippedEngine
    roles: dict[str, str] = field(default_factory=dict)    # engine -> exercise|lead|requested
    notes: list[str] = field(default_factory=list)

    @property
    def names(self) -> list[str]:
        return [getattr(a, "name", repr(a)) for a in self.selected]

    def to_dict(self) -> dict:
        return {
            "attack_class": self.requirement.attack_class if self.requirement else "",
            "requirement": self.requirement.to_dict() if self.requirement else None,
            "selected": self.names,
            "roles": dict(self.roles),
            "skipped": [s.to_dict() for s in self.skipped],
            "notes": list(self.notes),
        }


def _declared(adapter) -> frozenset[str]:
    """The capabilities an adapter declares available, or an empty set.

    A probe that raises yields an empty set, and the caller keeps the engine: a
    probe bug must not narrow the surface silently.
    """
    try:
        return frozenset(c.key for c in adapter.inspect_capabilities() if c.available)
    except Exception:  # noqa: BLE001 -- a probe bug is not a routing decision
        return frozenset()


def _gap_engines(model_gaps: Iterable[str]) -> dict[str, list[str]]:
    """Engine name -> the gaps that asked for it, from the escalation map."""
    from ..escalation import SHAPE_REMEDIES

    wanted: dict[str, list[str]] = {}
    for gap in model_gaps:
        for remedy in SHAPE_REMEDIES.get(gap, ()):
            if remedy.startswith("engine:"):
                wanted.setdefault(remedy.split(":", 1)[1], []).append(gap)
    return wanted


def route(adapters: list, *, attack_class: str = "",
          target_types: Optional[tuple[str, ...]] = None,
          require_capability: Optional[str] = None,
          model_gaps: Iterable[str] = (),
          measured: Optional[dict[str, set[str]]] = None) -> EngineRoute:
    """Order and filter the adapters for a class, naming every skip.

    ``measured`` is ``{engine: {classes it reported on the labelled corpus}}``,
    normally read from an ``engines bench`` result; it refines the order only.
    """
    from .orchestrator import SkippedEngine

    out = EngineRoute()
    wanted_types = tuple(target_types) if target_types else ()
    requirement = requirement_for(attack_class) if attack_class else None
    out.requirement = requirement
    gap_wanted = _gap_engines(tuple(model_gaps))
    scores: list[tuple[int, str, object, str]] = []

    for adapter in adapters:
        name = getattr(adapter, "name", repr(adapter))
        try:
            types = tuple(adapter.target_types())
        except Exception:  # noqa: BLE001
            types = ()
        if wanted_types and types and not set(wanted_types) & set(types):
            out.skipped.append(SkippedEngine(
                name, f"declares target types {sorted(types)}, not {sorted(wanted_types)}"))
            continue
        caps = _declared(adapter)
        if require_capability:
            if caps and require_capability not in caps:
                out.skipped.append(SkippedEngine(
                    name, f"does not declare capability {require_capability!r}"))
                continue
        role = "lead" if caps & LEAD_CAPABILITIES else "exercise"
        if requirement is not None and requirement.required:
            exercised = bool(caps & requirement.required)
            if not exercised:
                if name in gap_wanted:
                    # A measured model gap outranks the class filter: the gap names
                    # a construct this engine reads, so it runs to read it.
                    out.notes.append(
                        f"{name} cannot exercise {attack_class!r} but is selected by "
                        f"the model gap(s) {', '.join(sorted(set(gap_wanted[name])))}")
                    role = "requested"
                else:
                    out.skipped.append(SkippedEngine(
                        name,
                        f"cannot exercise attack class {attack_class!r}: it needs one "
                        f"of {sorted(requirement.required)}, and {name} declares "
                        f"{sorted(caps) or 'none'}"))
                    continue
            elif role == "lead":
                role = "exercise"
        elif requirement is not None and not requirement.modelled:
            role = "lead"
            out.notes.append(
                f"no engine can exercise {attack_class!r} (no executable model); "
                f"{name} is selected to lead on it")
        measured_classes = (measured or {}).get(name) or set()
        rank = 0 if (attack_class and attack_class in measured_classes) else 1
        scores.append((rank, name, adapter, role))

    scores.sort(key=lambda row: (row[0], row[1]))
    for rank, name, adapter, role in scores:
        out.selected.append(adapter)
        out.roles[name] = role
        if rank == 0:
            out.notes.append(f"{name} reported {attack_class!r} on the labelled "
                             "corpus, so it runs first for that class")
    return out


__all__ = ["ClassRequirement", "EngineRoute", "requirement_for", "route",
           "EXECUTION_CAPABILITIES", "LEAD_CAPABILITIES"]
