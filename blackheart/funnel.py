"""Where a tree's model stops: contracts -> modelled operations -> properties.

The certifier can only break a property it was given, so the question that
decides whether a target is workable is not "how much of it did the model read"
but "did the model derive anything worth breaking". A contract the model reads
perfectly and derives nothing for is not a clean target; it is a target with no
hypothesis, and every verdict over it is `INCOMPLETE`.

This command answers that question with a denominator that travels with the
verdict: it opens every production contract in a tree, synthesizes each one on
its own *and* inside the composed protocol, and reports

* how many entry points the model read (modelled / total),
* which properties were derived, and at which level -- a bank derives its
  `solvency` invariant only in the composition, never alone,
* which contracts derived nothing, which is the model backlog.

It is an instrument, not an engine: every number comes from `synthesize` and
`build_protocol`, and the exit code is fail-closed (2) when a tree derives no
property at all, when the profile was truncated, or when it read no contract.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable, Optional

#: Kinds that are declarations or pure code: an interface has no implementation
#: to model and a library is not a callable target on its own.
NOT_A_TARGET_KINDS = frozenset({"interface", "library"})


def _instance_prefix(contract: str) -> "re.Pattern[str]":
    """The contract prefix of a property id, instance marker included.

    A composed target names an instance ``Name``, ``Name#2`` or
    ``Name@Creator:slot``, and a single contract's id carries no prefix at all.
    The slot is one segment, so the pattern consumes it when it follows the
    creator.
    """
    return re.compile(r"^" + re.escape(contract) + r"(?:@[^:]+(?::[^:]+)?|#\d+)?:")


def bare_id(inv_id: str, contract: str = "") -> str:
    """The id without its own contract prefix, so single and composed agree."""
    if not contract:
        return inv_id
    return _instance_prefix(contract).sub("", inv_id, count=1)


def family_of(inv_id: str, contract: str = "") -> str:
    """Group a property id into a family, for the histogram only.

    Ids are ``<instance>:<family>[:<detail>]`` and the instance is the contract,
    an instance of it, or nothing. This is display grouping, never a taxonomy: an
    id the rule does not recognise is reported whole rather than guessed at.
    """
    rest = bare_id(inv_id, contract)
    head = rest.split(":", 1)[0] if rest else ""
    return head or inv_id


@dataclass(frozen=True)
class ContractRow:
    """One contract's place in the funnel."""

    name: str
    path: str
    kind: str
    entry_points: int
    modelled: int
    unmodelled: int
    single: tuple[str, ...] = ()
    composed: tuple[str, ...] = ()
    complete: bool = False
    reason: str = ""
    #: The venue class the manipulation layer reads from this surface, filled
    #: only for a row that derived no property. ``""`` means the classifier had
    #: nothing to say; ``class_note`` then carries its reason.
    venue: str = ""
    class_note: str = ""

    @property
    def properties(self) -> tuple[str, ...]:
        """Every property, once: a composition re-derives what a contract already had."""
        seen: dict[str, None] = {}
        for inv_id in self.single + self.composed:
            seen.setdefault(bare_id(inv_id, self.name), None)
        return tuple(seen)

    @property
    def status(self) -> str:
        if self.kind.lower() in NOT_A_TARGET_KINDS or self.entry_points == 0:
            return "NOT_A_TARGET"
        if self.properties:
            return "PROPERTY"
        if self.modelled:
            return "NO_PROPERTY"
        return "NOT_MODELLED"

    def families(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(family_of(i, self.name) for i in self.properties))

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "path": self.path,
            "kind": self.kind,
            "entry_points": self.entry_points,
            "modelled": self.modelled,
            "unmodelled": self.unmodelled,
            "single": list(self.single),
            "composed": list(self.composed),
            "properties": list(self.properties),
            "families": list(self.families()),
            "complete": self.complete,
            "status": self.status,
            "reason": self.reason,
            "venue": self.venue,
            "class_note": self.class_note,
        }


@dataclass
class FunnelReport:
    """The whole measurement, with its denominators."""

    source: str
    rows: tuple[ContractRow, ...] = ()
    total_contracts: int = 0
    skipped: tuple[str, ...] = ()
    deep: Optional[dict] = None
    notes: tuple[str, ...] = field(default_factory=tuple)

    # -- denominators -----------------------------------------------------
    @property
    def truncated(self) -> bool:
        return bool(self.skipped)

    def _targets(self) -> tuple[ContractRow, ...]:
        return tuple(r for r in self.rows if r.status != "NOT_A_TARGET")

    @property
    def entry_points(self) -> int:
        return sum(r.entry_points for r in self.rows)

    @property
    def modelled(self) -> int:
        return sum(r.modelled for r in self.rows)

    @property
    def with_property(self) -> tuple[ContractRow, ...]:
        return tuple(r for r in self.rows if r.properties)

    @property
    def without_property(self) -> tuple[ContractRow, ...]:
        return tuple(r for r in self._targets() if not r.properties)

    def families(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for row in self.rows:
            for fam in row.families():
                counts[fam] = counts.get(fam, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))

    # -- verdict ----------------------------------------------------------
    def blocked(self) -> str:
        """Why this measurement cannot be read as anything but a gap, or ""."""
        if self.total_contracts == 0:
            # The deriver's own refusal is the real reason a tree it saw could not
            # be modelled; naming Solidity here instead would misdescribe it.
            if self.notes:
                return self.notes[0]
            return ("no model could be derived for this tree (this command reads "
                    "Solidity, Vyper, Rust/Anchor+pallet, JavaScript/TypeScript and "
                    "Python production source)")
        if self.truncated:
            return (f"{len(self.skipped)} contract(s) were not opened; a partial "
                    "profile is not the tree's")
        if not self.rows:
            return "no contract was modelled"
        if not self.with_property:
            return (f"no property was derived for any of the {len(self._targets())} "
                    "target(s): the model can read this tree but cannot state what "
                    "should hold about it, so a no-violation verdict here would be "
                    "a clean over code with no hypothesis")
        if not any(r.modelled for r in self.rows):
            return "no reachable operation was modelled"
        return ""

    def verdict_line(self) -> str:
        targets = self._targets()
        frac = (f"{self.modelled}/{self.entry_points}"
                if self.entry_points else "0/0")
        with_prop = len(self.with_property)
        line = (f"funnel: {len(self.rows)} of {self.total_contracts} contract(s) "
                f"read; {frac} entry point(s) modelled; "
                f"{with_prop} contract(s) with a derived property "
                f"({with_prop}/{len(targets) or 0} target(s))")
        reason = self.blocked()
        return f"{line}\nBLOCKED - {reason}" if reason else f"{line}\nOK"

    def render(self) -> str:
        lines = [self.verdict_line(), ""]
        if self.rows:
            lines.append(f"{'contract':34} {'kind':10} {'ops':>7} {'props':>5}  "
                         f"{'status':13} families")
            for row in sorted(self.rows, key=lambda r: (r.status == "PROPERTY",
                                                        -len(r.properties), r.name)):
                ops = f"{row.modelled}/{row.entry_points}"
                fam = (", ".join(row.families()) or row.reason
                       or (f"class: {row.venue}" if row.venue else "")
                       or row.class_note or "-")
                lines.append(f"{row.name[:34]:34} {row.kind[:10]:10} {ops:>7} "
                             f"{len(row.properties):>5}  {row.status:13} {fam}")
        fams = self.families()
        if fams:
            lines.append("")
            lines.append("families: " + ", ".join(f"{k} x{v}" for k, v in fams.items()))
        missing = self.without_property
        if missing:
            lines.append("")
            lines.append(f"{len(missing)} target(s) derived no property -- the model "
                         "backlog, not a clean result:")
            for row in missing:
                detail = (row.reason or
                          f"{row.modelled} operation(s) modelled, no property "
                          "derived from the surface")
                if row.venue:
                    detail += (f" (class: {row.venue} -- the manipulation layer "
                               "prices this, not a state invariant)")
                elif row.class_note:
                    detail += f" ({row.class_note})"
                lines.append(f"  {row.name}: {detail}")
        if self.deep:
            lines.append("")
            lines.append("deep run: " + ", ".join(
                f"{k}={v}" for k, v in self.deep.items()))
        for note in self.notes:
            lines.append(f"note: {note}")
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "contracts": [r.to_dict() for r in self.rows],
            "total_contracts": self.total_contracts,
            "skipped_contracts": list(self.skipped),
            "truncated": self.truncated,
            "entry_points": self.entry_points,
            "modelled": self.modelled,
            "contracts_with_property": len(self.with_property),
            "contracts_without_property": len(self.without_property),
            "families": self.families(),
            "blocked": self.blocked(),
            "deep": self.deep,
            "notes": list(self.notes),
        }


def _entry_points(surface) -> int:
    """Externally callable functions an unprivileged actor can reach."""
    count = 0
    for fn in getattr(surface, "functions", ()):
        if getattr(fn, "declaration_only", False):
            continue
        if getattr(fn, "is_constructor", False):
            continue
        if getattr(fn, "visibility", "") in ("external", "public"):
            count += 1
    return count


def _single_properties(surface, registry: dict) -> tuple[tuple[str, ...], int, int, bool, str]:
    """Synthesize one contract alone: (properties, modelled, unmodelled, complete, reason)."""
    from .ingest.synthesize import synthesize

    try:
        _target, report = synthesize(surface, registry=registry)
    except Exception as exc:  # noqa: BLE001 - a model failure is a named gap
        return (), 0, 0, False, f"the model raised: {type(exc).__name__}: {exc}"
    coverage = report.model_coverage if isinstance(report.model_coverage, dict) else {}
    complete = bool(coverage.get("complete", False))
    return (tuple(report.invariants), len(report.modelled_ops),
            len(report.unmodelled_ops), complete, "")


def _composed_properties(contracts: dict) -> tuple[dict[str, tuple[str, ...]], str]:
    """Compose the tree and attribute each derived property to its contract."""
    from .ingest.protocol import build_protocol

    try:
        target, _report = build_protocol(contracts, infer_links=True)
        specs = target.invariants()
    except Exception as exc:  # noqa: BLE001 - an uncomposable tree is a named gap
        return {}, f"the composition raised: {type(exc).__name__}: {exc}"
    by_contract: dict[str, list[str]] = {name: [] for name in contracts}
    for spec in specs:
        inv_id = getattr(spec, "inv_id", "")
        owner = next((name for name in contracts
                      if inv_id == name or inv_id.startswith((name + ":", name + "@",
                                                              name + "#"))), "")
        if owner:
            by_contract[owner].append(inv_id)
    return {k: tuple(v) for k, v in by_contract.items()}, ""


def _venue_class(surface) -> tuple[str, str]:
    """What class the surface *is*, when no state property was derived.

    A contract the model reads and derives nothing for is not necessarily a
    weak model: a lending market's defect is a *price* the attacker moves, which
    no state invariant expresses (the vulnerable and guarded twins of
    ``harnesses/adversarial`` have byte-identical code and differ only in the
    oracle the deployment wires in). Naming the class is what separates "the
    model cannot read this" from "this is not a state-invariant class".
    """
    from .manipulation.model import UNKNOWN, classify

    try:
        venue, _surface, reason = classify((surface,), surface.name)
    except Exception as exc:  # noqa: BLE001 - a classifier fault is a note, not a crash
        return "", f"the manipulation classifier raised {type(exc).__name__}"
    if venue == UNKNOWN:
        return "", reason
    return venue, ""


def _model_rows(source: str) -> Optional[FunnelReport]:
    """The denominator for a tree whose model is not a Solidity/Vyper surface.

    The funnel asks whether the model *derives a property*, not only whether it
    reads code. A Rust, JavaScript/TypeScript or Python tree's executable model is
    derived by ``ingest.source_model`` -- the same dispatch ``hunt --source``
    runs -- but this command answered ``BLOCKED`` for every one of them, which
    reads as "no property" over a model that asserts two. The denominator travels
    with the verdict, so a language whose model exists here must be measured here.
    """
    from .control import load_source_tree

    modelled_suffixes = (".rs", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".py")
    if not load_source_tree(source, suffixes=modelled_suffixes):
        return None
    from .ingest.source_model import (ModelNotDerivable, derive_model_target,
                                      source_authority)

    try:
        with source_authority():
            derived = derive_model_target(source)
    except ModelNotDerivable as exc:
        return FunnelReport(source=source, notes=(str(exc),))
    if derived.kind not in ("anchor", "pallet", "javascript", "typescript", "python"):
        return None
    if derived.kind in ("javascript", "typescript", "python"):
        return _ledger_rows(source, derived.kind)
    target = derived.target
    specs = tuple(target.invariants())
    properties = tuple(spec.inv_id for spec in specs)
    ops = tuple(target.ops())
    # An *unbound account* is a gap in the Anchor model (its invariants encode the
    # bindings), so one instruction that breaks one is not modelled there. Every
    # other model derives its invariants from the code, so a break is a candidate
    # finding -- counting it as "unmodelled" would hide the thing we came for.
    modelled = 0
    for op in ops:
        state = target.reset()
        target.step(state, op.name, "attacker", {})
        if all(spec.evaluate(state) is not False for spec in specs):
            modelled += 1
    reason = ("account-level model: an instruction counts as modelled when every "
              "writable account it touches is bound; handler bodies and lamport "
              "arithmetic are not modelled, so a value bug there needs the "
              "manual read")
    from .ingest.source_model import model_candidates

    row = ContractRow(
        name=derived.name, path=str(source), kind=derived.kind,
        entry_points=len(ops), modelled=modelled, unmodelled=len(ops) - modelled,
        single=properties, complete=modelled == len(ops), reason=reason,
    )
    return FunnelReport(source=source, rows=(row,),
                        total_contracts=max(1, len(model_candidates(source))),
                        notes=(f"{derived.kind} model: {len(ops)} operation(s), "
                               f"{len(properties)} propert(ies)",))


def _ledger_rows(source: str, kind: str) -> FunnelReport:
    """One row per class: the model derives a class, so a class is the denominator."""
    from .ingest.js_ts_synth import synthesize_js_ts_all
    from .ingest.py_synth import synthesize_python_all

    syntheses = (synthesize_python_all(source) if kind == "python"
                 else synthesize_js_ts_all(source))
    rows: list[ContractRow] = []
    for synthesis in syntheses:
        target = synthesis.target
        if target is None:
            continue
        ops = tuple(target.ops())
        properties = tuple(spec.inv_id for spec in target.invariants())
        rows.append(ContractRow(
            name=target.name.split(":", 1)[-1], path=str(source), kind=kind,
            entry_points=len(ops), modelled=len(ops), unmodelled=0,
            single=properties, complete=True,
            reason=("statement-level balance-accounting model; each class is "
                    "measured on its own state, and no cross-class call is "
                    "composed"),
        ))
    note = (f"{kind} model: {len(rows)} class(es), one row per class; the "
            "classes share no state")
    return FunnelReport(source=source, rows=tuple(rows),
                        total_contracts=max(1, len(rows)), notes=(note,))


def run_funnel(source: str, *, contract: str = "", max_contracts: int = 0,
               deep: bool = False, compose: bool = True) -> FunnelReport:
    """Measure a tree: what the model read, and what it derived.

    Every contract is profiled by default. ``max_contracts`` narrows the run
    explicitly and the report is then ``truncated`` -- a partial profile is not
    the tree's, so it cannot be read as a verdict.
    """
    from .control import load_source_tree
    from .ingest.model_gap import _scan_registry

    files = load_source_tree(source, suffixes=(".sol", ".vy"))
    if not files:
        model_report = _model_rows(source)
        if model_report is not None:
            return model_report
    registry = _scan_registry(files)
    names = sorted(registry)
    if contract:
        if contract not in registry:
            raise ValueError(f"contract {contract!r} is not in {source}; "
                             f"known: {', '.join(names[:8])}")
        names = [contract]
    elif max_contracts > 0:
        names = names[:max_contracts]
    skipped = tuple(n for n in sorted(registry) if n not in set(names))

    production = {n: registry[n] for n in names
                  if registry[n].kind.lower() not in NOT_A_TARGET_KINDS}
    composed: dict[str, tuple[str, ...]] = {}
    notes: list[str] = []
    if compose and production:
        composed, compose_note = _composed_properties(production)
        if compose_note:
            notes.append(compose_note)

    rows: list[ContractRow] = []
    for name in names:
        surface = registry[name]
        entry_points = _entry_points(surface)
        if surface.kind.lower() in NOT_A_TARGET_KINDS:
            rows.append(ContractRow(name, surface.path, surface.kind, entry_points,
                                    0, 0, reason="a declaration or library, not a target"))
            continue
        single, modelled, unmodelled, complete, reason = _single_properties(
            surface, registry)
        venue = class_note = ""
        if not single and not composed.get(name):
            venue, class_note = _venue_class(surface)
        rows.append(ContractRow(
            name, surface.path, surface.kind, entry_points, modelled, unmodelled,
            single=single, composed=composed.get(name, ()), complete=complete,
            reason=reason, venue=venue, class_note=class_note))

    report = FunnelReport(source=source, rows=tuple(rows),
                          total_contracts=len(registry), skipped=skipped,
                          notes=tuple(notes))
    if deep:
        report.deep = _deep_summary(source, contract)
    return report


def _deep_summary(source: str, contract: str) -> dict:
    """Run the source pipeline and keep only its verdict, never an upgrade."""
    from .pipeline import PipelineConfig, run_source_pipeline

    config = PipelineConfig(source_path=source, contract_name=contract)
    try:
        result = run_source_pipeline(config)
    except Exception as exc:  # noqa: BLE001 - a failed run is reported, not hidden
        return {"verdict": "ERROR", "reason": f"{type(exc).__name__}: {exc}"}
    certificate = getattr(result, "certificate", {}) or {}
    summary = {
        "status": getattr(result, "status", ""),
        "target": getattr(result, "target", ""),
        "invariant": getattr(result, "invariant_id", ""),
        "witness": certificate.get("witness") if isinstance(certificate, dict) else "",
        "poc": (getattr(result, "poc", {}) or {}).get("status", ""),
    }
    return {k: v for k, v in summary.items() if v not in (None, "", [], {})}


def families_of(rows: Iterable[ContractRow]) -> dict[str, int]:
    """The family histogram over any row set (a small helper for callers)."""
    counts: dict[str, int] = {}
    for row in rows:
        for fam in row.families():
            counts[fam] = counts.get(fam, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))
