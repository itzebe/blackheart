"""Formulate how a codebase can be exploited, from the codebase itself.

A catalogue answers "is this one of the bugs I know?". It cannot answer the
question a research tool exists for: *what is wrong here* -- including the class
nobody has named yet, and the class that needs no money, no reentrancy and no
oracle. This layer derives candidate attacks from the target's own structure and
then tries to **falsify** each one with the strongest engine that can express it.

Eight **levers** are distinguished, because they need different searches:

=============  ==============================================  ==================
lever          derived from                                    falsified by
=============  ==============================================  ==================
MONEY          a per-actor asset family + value-moving ops     flash bundles
AUTHORITY      a slot some writers guard and another does not  certifier
DELEGATION     a code slot written and called through         certifier
STATE          relations the behaviour exhibits               relations, peers
ORDERING       a guard that reads the clock / a nonce         certifier
INFORMATION    a scalar one op reads to price, another writes flash, certifier
AVAILABILITY   an operation that can be made unreachable      relations liveness
INPUT          a lead the scanner sees, no model can run      nothing -- named
=============  ==============================================  ==================

Three rules keep it honest:

* **Every hypothesis cites evidence.** A structural fact -- an asset family, a
  guarded writer, a clock input, a code slot, a `file:line` asymmetry -- or it is
  not derived. Nothing is produced from a name in a comment.
* **A verdict names the engine that produced it, or the reason none can.**
  `UNTESTABLE` is never "clean"; it names the missing power. `BLIND` means no
  model could be derived at all.
* **A bounded miss is not a negative.** `HELD` means the engines found nothing
  inside the printed bound, and the report carries the bound.

Money is one lever, not the point. An unguarded upgrade, a clock-gated drain, a
permanently poisonable pool and a borrowed-capital extraction are the same
machinery here: derive, falsify, price, name the blind spot.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from ..assurance import CertifyConfig, certify
from ..value import FieldKind, classify_field, is_attacker_actor


class Lever(str, Enum):
    MONEY = "money"
    AUTHORITY = "authority"
    DELEGATION = "delegation"
    STATE = "state"
    ORDERING = "ordering"
    INFORMATION = "information"
    AVAILABILITY = "availability"
    INPUT = "input"


FALSIFIED = "FALSIFIED"
HELD = "HELD"
UNTESTABLE = "UNTESTABLE"
BLIND = "BLIND"
EXECUTABLE = "EXECUTABLE"
LEADS_ONLY = "LEADS_ONLY"


@dataclass
class Hypothesis:
    """One derived way in, with the evidence that produced it."""

    lever: Lever
    subject: str
    claim: str
    evidence: list[str] = field(default_factory=list)
    engine: str = ""
    verdict: str = HELD
    sequence: tuple[tuple[str, str], ...] = ()
    impact: str = ""
    value_moved: int = 0
    blind_spot: str = ""
    detail: str = ""

    @property
    def found(self) -> bool:
        return self.verdict == FALSIFIED

    def to_dict(self) -> dict:
        return {"lever": self.lever.value, "subject": self.subject,
                "claim": self.claim, "evidence": list(self.evidence),
                "engine": self.engine, "verdict": self.verdict,
                "sequence": [list(s) for s in self.sequence],
                "impact": self.impact, "value_moved": self.value_moved,
                "blind_spot": self.blind_spot, "detail": self.detail}

    def line(self) -> str:
        mark = {"FALSIFIED": "!!", "HELD": "  ", "UNTESTABLE": " ?", "BLIND": " ?"}
        seq = (" | " + " -> ".join(f"{a}:{o}" for o, a in self.sequence)
               if self.sequence else "")
        extra = f" [{self.impact}]" if self.impact else ""
        return (f"{mark.get(self.verdict, ' ?')} {self.lever.value:<12} "
                f"{self.verdict:<10} {self.subject}: {self.detail or self.claim}"
                f"{extra}{seq}")


@dataclass
class FormulationReport:
    source: str
    language: str = ""
    tier: str = BLIND
    model: str = ""
    status: str = "BLIND"
    hypotheses: list[Hypothesis] = field(default_factory=list)
    levers: dict[str, int] = field(default_factory=dict)
    blind_spots: list[str] = field(default_factory=list)
    bound: dict[str, Any] = field(default_factory=dict)
    target: Any = None  # the derived Target (not serialized); kept for composition
    note: str = ""

    @property
    def found(self) -> list[Hypothesis]:
        return [h for h in self.hypotheses if h.found]

    @property
    def untestable(self) -> list[Hypothesis]:
        return [h for h in self.hypotheses if h.verdict == UNTESTABLE]

    def to_dict(self) -> dict:
        return {"source": self.source, "language": self.language,
                "tier": self.tier, "model": self.model, "status": self.status,
                "levers": dict(self.levers), "bound": dict(self.bound),
                "found": [h.to_dict() for h in self.found],
                "hypotheses": [h.to_dict() for h in self.hypotheses],
                "blind_spots": list(self.blind_spots), "note": self.note}

    def render(self) -> str:
        lines = [f"formulate: {self.source} -- {self.status}",
                 f"  tier {self.tier} ({self.model or 'no model'}); levers "
                 f"{dict(sorted(self.levers.items()))}"]
        for hypothesis in self.hypotheses:
            lines.append("  " + hypothesis.line())
        if self.blind_spots:
            lines.append("  blind spots:")
            for spot in self.blind_spots:
                lines.append(f"    - {spot}")
        if self.bound:
            lines.append("  bound: " + ", ".join(f"{k}={v}" for k, v in self.bound.items()))
        if self.note:
            lines.append(f"  note: {self.note}")
        lines.append("  a formulation is a set of leads about the model, never findings")
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Derivation: from structure, never from a name in a comment
# --------------------------------------------------------------------------- #

def _ops(target: Any) -> list[Any]:
    try:
        return list(target.ops())
    except Exception:
        return []


def _actors(target: Any) -> set[str]:
    return {a for op in _ops(target) for a in getattr(op, "actors", ())}


def _attacker(target: Any) -> str:
    actors = _actors(target)
    return next((a for a in sorted(actors) if is_attacker_actor(a)),
                sorted(actors)[0] if actors else "attacker")


def _snapshot(target: Any) -> dict:
    """The flat value view. A composed target nests per contract, and reading
    that as-is hides every asset family -- which silently dropped the MONEY and
    INFORMATION levers on multi-contract targets."""
    reader = getattr(target, "value_snapshot", None) or target.snapshot
    try:
        return dict(reader(target.reset()))
    except Exception:
        return {}


def _value_surface(snapshot: dict) -> tuple[list[str], list[str], int]:
    """Per-actor asset families, protocol scalars, and the protocol's magnitude."""
    assets: list[str] = []
    scalars: list[str] = []
    magnitude = 0
    for name, value in snapshot.items():
        kind = classify_field(name, value)
        if kind is FieldKind.ASSET:
            assets.append(name)
        elif kind is FieldKind.PROTOCOL and isinstance(value, int):
            scalars.append(name)
            magnitude = max(magnitude, int(value))
    return assets, scalars, magnitude


def _invariant_ids(target: Any) -> list[str]:
    try:
        return [spec.inv_id for spec in target.invariants()]
    except Exception:
        return []


def _param_names(op: Any) -> set[str]:
    return set(getattr(op, "param_domain", {}) or {})


def _has_time_input(target: Any) -> bool:
    return any("__block_timestamp__" in _param_names(op) or "__nonce__" in _param_names(op)
               for op in _ops(target))


def _asymmetries(path: str) -> list[Any]:
    """Authority-slot writers that disagree, from the source itself."""
    if not path:
        return []
    found: list[Any] = []
    try:
        from ..ingest.guard_asymmetry import scan_tree, scan_vyper_tree

        found = list(scan_tree(path)) + list(scan_vyper_tree(path))
    except Exception:
        return []
    return found


def derive(target: Any, *, path: str = "", name: str = "") -> list[Hypothesis]:
    """Derive the candidate attacks this target's own structure admits.

    Each hypothesis names the structural fact that produced it. Nothing here
    reads a category name, a comment or a rule id: a lever is derived from what
    the model *is* -- an asset family, a guarded writer, a clock input, a code
    slot -- so a class no catalogue contains is still reachable.
    """
    hypotheses: list[Hypothesis] = []
    snapshot = _snapshot(target)
    assets, scalars, magnitude = _value_surface(snapshot)
    invariants = _invariant_ids(target)
    subject = name or getattr(target, "name", "target")
    actor = _attacker(target)

    if assets:
        hypotheses.append(Hypothesis(
            Lever.MONEY, subject,
            f"{actor} can take value it is not entitled to with no capital of its own",
            evidence=[f"asset family(s): {', '.join(assets)}"]
            + ([f"protocol magnitude: {magnitude}"] if magnitude else []),
            engine="flash bundles"))
        hypotheses.append(Hypothesis(
            Lever.MONEY, subject,
            "the protocol's recorded value stays covered by what it holds",
            evidence=[f"asset family(s): {', '.join(assets)}",
                      "conservation/solvency invariants the model derives"],
            engine="certifier"))

    hypotheses.append(Hypothesis(
        Lever.STATE, subject,
        "every state relation this behaviour exhibits holds under every reachable sequence",
        evidence=[f"state field(s): {', '.join(list(snapshot)[:8]) or 'none'}"],
        engine="relations + certifier"))

    if _ops(target):
        hypotheses.append(Hypothesis(
            Lever.AVAILABILITY, subject,
            "an operation that is available cannot be made permanently unavailable",
            evidence=[f"{len(_ops(target))} operation(s) in the model"],
            engine="relations (liveness)"))

    if _has_time_input(target):
        hypotheses.append(Hypothesis(
            Lever.ORDERING, subject,
            "the clock or nonce an operation gates on is an input the actor can choose",
            evidence=["a parameter domain carries __block_timestamp__/__nonce__"],
            engine="certifier"))

    for scalar in scalars[:4]:
        hypotheses.append(Hypothesis(
            Lever.INFORMATION, subject,
            f"`{scalar}` is read where value is decided and written by an operation",
            evidence=[f"protocol scalar: {scalar}"],
            engine="flash + certifier"))

    for asymmetry in _asymmetries(path)[:12]:
        slot = getattr(asymmetry, "slot", "")
        unguarded = ", ".join(getattr(asymmetry, "unguarded", ())[:3])
        guarded = ", ".join(getattr(asymmetry, "guarded", ())[:3])
        lever = (Lever.DELEGATION
                 if any(t in slot.lower() for t in ("implementation", "impl", "logic",
                                                    "delegate"))
                 else Lever.AUTHORITY)
        hypotheses.append(Hypothesis(
            lever, f"{asymmetry.contract}.{slot}",
            (f"`{unguarded}` writes `{slot}` with no guard while `{guarded}` guards it"
             if guarded else f"`{unguarded}` writes `{slot}` with no guard"),
            evidence=[f"{getattr(asymmetry, 'path', '')}:{getattr(asymmetry, 'line', 0)}",
                      f"guarded: {guarded or 'none'}", f"unguarded: {unguarded or 'none'}"],
            engine="certifier (authorization invariant)"))

    for inv in invariants:
        if inv.startswith("authorization:"):
            hypotheses.append(Hypothesis(
                Lever.AUTHORITY, subject,
                f"only the holder of `{inv.split(':', 1)[1]}` can write it",
                evidence=[f"declared invariant: {inv}"], engine="certifier"))
    return hypotheses


# --------------------------------------------------------------------------- #
# Falsification: run the strongest engine each lever admits
# --------------------------------------------------------------------------- #

def _sequence(witness: dict) -> tuple[tuple[str, str], ...]:
    return tuple((str(step.get("action", "")), str(step.get("actor", "")))
                 for step in witness.get("minimal_sequence", []) or [])


def _lever_for_invariant(invariant_id: str) -> Lever:
    # A composed model prefixes the contract (`Bank:authorization:owner`), so the
    # prefix test missed every authority witness and filed it as STATE.
    if "authorization:" in invariant_id:
        return Lever.AUTHORITY
    if "liveness" in invariant_id or invariant_id.startswith("no-dead-end"):
        return Lever.AVAILABILITY
    if any(t in invariant_id for t in ("price", "rate", "valuation")):
        return Lever.INFORMATION
    if any(t in invariant_id for t in ("conservation", "supply", "solvency",
                                       "reserve", "outflow", "share")):
        return Lever.MONEY
    return Lever.STATE


def _bucket(report: FormulationReport, by_lever: dict[Lever, list[Hypothesis]],
            lever: Lever, engine: str,
            evidence: Optional[list[str]] = None) -> Hypothesis:
    """The first unfound hypothesis for a lever, or a new one that carries its evidence.

    A witness for a lever no derivation anticipated (an authority break in a tree
    whose only structural signal was the declared invariant) still cites the fact
    that produced it: the invariant id and the bound. Evidence is mandatory.
    """
    for hypothesis in by_lever.get(lever, []):
        if not hypothesis.found:
            return hypothesis
    created = Hypothesis(lever, report.model or report.source,
                         "a derived attack holds here", engine=engine,
                         evidence=list(evidence or []))
    report.hypotheses.append(created)
    by_lever.setdefault(lever, []).append(created)
    return created


def falsify(report: FormulationReport, target: Any, *, depth: int = 3,
            budget: int = 200_000, flash_depth: int = 4,
            widen: int = 0) -> None:
    """Try every derived hypothesis with the engine that can express it.

    ``widen`` escalates a *truncated, witness-free* certifier run to a higher
    bound (geometrically, up to ``widen`` rounds) before the run is allowed to
    conclude. A bounded miss is not a negative: when the search stopped only
    because it ran out of budget, spending more budget is the honest next step,
    not a ``HELD`` verdict.
    """
    by_lever: dict[Lever, list[Hypothesis]] = {}
    for hypothesis in report.hypotheses:
        by_lever.setdefault(hypothesis.lever, []).append(hypothesis)

    certificate = None
    try:
        certificate = certify(target, CertifyConfig(
            max_depth=depth, max_sequences=budget, price_findings=True))
        rounds = 0
        while (rounds < widen and certificate is not None
               and not getattr(certificate, "exhaustive", True)
               and not getattr(certificate, "violations", None)):
            rounds += 1
            depth *= 2
            budget *= 2
            certificate = certify(target, CertifyConfig(
                max_depth=depth, max_sequences=budget, price_findings=True))
            report.bound["widened_rounds"] = rounds
            report.bound["final_depth"] = depth
    except Exception as exc:  # noqa: BLE001 -- a failed engine is a named gap
        report.blind_spots.append(f"certifier could not run: {type(exc).__name__}: {exc}")

    if certificate is not None:
        report.bound["certifier"] = (f"depth {depth}, "
                                     f"{certificate.sequences_tested} sequences, "
                                     f"exhaustive={certificate.exhaustive}")
        seen: set[tuple[str, str]] = set()
        for witness in getattr(certificate, "violations", []) or []:
            invariant_id = str(witness.get("invariant_id", ""))
            lever = _lever_for_invariant(invariant_id)
            # One hypothesis per (lever, invariant): re-bucketing every witness
            # produced duplicate claims whose "sequence" mixed two contracts.
            key = (lever.value, invariant_id)
            if key in seen:
                continue
            seen.add(key)
            hypothesis = _bucket(report, by_lever, lever, "certifier",
                                 [f"invariant {invariant_id}",
                                  f"{certificate.sequences_tested} sequences at "
                                  f"depth {depth}"])
            if hypothesis.found:
                continue
            hypothesis.verdict = FALSIFIED
            hypothesis.sequence = _sequence(witness)
            hypothesis.engine = "certifier"
            hypothesis.detail = (f"`{invariant_id}` breaks in "
                                 f"{witness.get('length', len(hypothesis.sequence))} step(s)")
            profit = witness.get("attacker_profit")
            if isinstance(profit, int) and profit:
                hypothesis.value_moved = profit
                hypothesis.impact = f"profit {profit}"

    if by_lever.get(Lever.MONEY) or by_lever.get(Lever.INFORMATION):
        try:
            from ..value.flash import PROFITABLE, flash_bundles

            bundles = flash_bundles(target, depth=flash_depth)
            report.bound["flash"] = (f"depth {flash_depth}, {bundles.scenarios} bundles, "
                                     f"loans {list(bundles.capitals_tried)}")
            if bundles.status == PROFITABLE and bundles.best:
                lever = Lever.MONEY if by_lever.get(Lever.MONEY) else Lever.INFORMATION
                hypothesis = _bucket(report, by_lever, lever, "flash",
                                     [f"loan {bundles.best.borrowed} with own "
                                      f"capital {bundles.own_capital}",
                                      f"backing {bundles.backing}"])
                hypothesis.verdict = FALSIFIED
                hypothesis.engine = "flash bundles"
                hypothesis.sequence = tuple((op, actor)
                                            for op, actor, _p in bundles.best.sequence)
                hypothesis.value_moved = bundles.best.net
                hypothesis.impact = f"net {bundles.best.net} of {bundles.backing} backing"
                hypothesis.detail = (f"borrow {bundles.best.borrowed} with own capital "
                                     f"{bundles.own_capital}, repay {bundles.best.debt}, "
                                     f"keep {bundles.best.net}")
            elif bundles.status in ("INCOMPLETE", "UNMODELLED"):
                report.blind_spots.append(
                    f"capital search: {bundles.status} -- {bundles.note}")
        except Exception as exc:  # noqa: BLE001
            report.blind_spots.append(f"capital search failed: {type(exc).__name__}: {exc}")

    try:
        from ..relations import investigate

        unnamed = investigate(target=target, name=report.source, depth=depth,
                              budget=min(budget, 60_000))
        report.bound["relations"] = (f"{unnamed.generated} relation(s) proposed, "
                                     f"{unnamed.states} state(s), "
                                     f"truncated={unnamed.truncated}")
        for verdict in unnamed.verdicts:
            if verdict.status not in ("UNNAMED", "DECLARED", "UNVERIFIED"):
                continue
            lever = Lever.AVAILABILITY if verdict.relation.kind == "liveness" else Lever.STATE
            hypothesis = _bucket(report, by_lever, lever, "relations",
                                 [f"relation {verdict.relation.rel_id}"])
            if hypothesis.found:
                continue
            hypothesis.sequence = tuple(verdict.sequence)
            hypothesis.engine = "relations"
            hypothesis.detail = f"{verdict.status}: {verdict.detail}"
            hypothesis.evidence.append(f"relation {verdict.relation.rel_id}")
            if verdict.status == "UNVERIFIED":
                hypothesis.verdict = UNTESTABLE
                hypothesis.blind_spot = "no independent oracle holds this relation"
            else:
                hypothesis.verdict = FALSIFIED
                hypothesis.impact = verdict.category or ""
        if unnamed.truncated:
            report.blind_spots.append("relations: the search was truncated at its bound")
        for gap in unnamed.gaps:
            report.blind_spots.append(f"relations gap: {gap}")
    except Exception as exc:  # noqa: BLE001
        report.blind_spots.append(f"relations could not run: {type(exc).__name__}: {exc}")

    # A second, *independent* falsifier: metamorphic equivalence needs no oracle
    # and reaches the class no invariant expresses -- a rounding direction, a
    # per-call payout, a first-mover bonus. The certifier cannot see a relative
    # bug (both sides satisfy every declared invariant); metamorphic compares two
    # executions the developer assumed equal and flags the actor who ends strictly
    # better. Adding it here means a target the certifier reports HELD is still
    # attacked by an engine that asks a different question.
    try:
        from ..metamorphic import MetamorphicConfig, run_metamorphic

        # Runs under the authority ``formulate`` establishes for the block (the
        # source-tree authority by default), so the second falsifier runs by
        # default on a local tree -- no record to bind, gate intact.
        meta = run_metamorphic(target, MetamorphicConfig(max_plans=60))
        report.bound["metamorphic"] = (
            f"{meta.plans_run} relation(s) run of {meta.plans_built}; "
            f"verdict {meta.verdict}")
        for lead in meta.leads:
            lever = Lever.MONEY if (lead.favored_gain or lead.economic) else Lever.STATE
            hypothesis = _bucket(
                report, by_lever, lever, "metamorphic",
                [f"relation {lead.relation}",
                 f"actor {lead.actor} ends better in "
                 f"{lead.primary_field or 'a field'}"])
            if hypothesis.found:
                continue
            hypothesis.verdict = FALSIFIED
            hypothesis.engine = "metamorphic"
            hypothesis.sequence = tuple(
                (str(step.get("action", "")), str(step.get("actor", "")))
                for step in lead.attack_sequence)
            if lead.favored_gain:
                hypothesis.value_moved = int(lead.favored_gain)
                hypothesis.impact = (
                    f"{lead.actor} gains {lead.favored_gain} in "
                    f"{lead.primary_field}; victim loses {lead.victim_loss}")
            hypothesis.detail = f"{lead.relation}: {lead.description}"
            hypothesis.evidence.append(f"relation {lead.relation}")
        if meta.unevaluable:
            report.blind_spots.append(
                f"metamorphic: {len(meta.unevaluable)} relation(s) were not "
                "evaluated; a relation that cannot run is not a negative")
    except Exception as exc:  # noqa: BLE001 -- a failed engine is a named gap
        report.blind_spots.append(
            f"metamorphic could not run: {type(exc).__name__}: {exc}")


def _formulation_authority(compatibility: Any, target: Any):
    """Authorise the model-level falsifiers for one formulation run.

    A local tree has no third-party compatibility record to bind, so -- exactly
    as the source pipeline does -- it runs under the repository's own source
    authority (its identity is the tree itself, read-only). An explicit
    ``compatibility`` record is honoured instead when given, and an authority the
    caller already installed is inherited, never widened.
    """
    if compatibility is not None:
        from contextlib import contextmanager

        from ..toolchain.enforce import ExecutionTarget, guarded

        @contextmanager
        def _explicit():
            name = str(getattr(target, "name", "target"))
            identity = ExecutionTarget(
                name=name,
                repository=str(getattr(target, "repository", "") or ""),
                commit=str(getattr(target, "commit", "") or ""))
            with guarded(compatibility, identity, "formulate"):
                yield
        return _explicit()

    from ..ingest.source_model import source_authority

    return source_authority()


def formulate(*, source: str = "", contract: str = "", target: Any = None,
              depth: int = 3, budget: int = 200_000,
              flash_depth: int = 4, widen: int = 0,
              compatibility: Any = None) -> FormulationReport:
    """Model a codebase and formulate how it can be exploited, end to end."""
    report = FormulationReport(source=source or getattr(target, "name", "target"),
                               bound={"depth": depth, "budget": budget})
    if target is not None:
        report.tier = EXECUTABLE
        report.model = getattr(target, "name", "model")
        report.target = target
        report.hypotheses = derive(target, name=report.model)
        with _formulation_authority(compatibility, target):
            falsify(report, target, depth=depth, budget=budget,
                    flash_depth=flash_depth, widen=widen)
    else:
        try:
            from ..ingest.source_model import derive_model_target

            model = derive_model_target(source, contract=contract)
        except Exception as exc:  # noqa: BLE001 -- no model is the honest answer
            report.tier = BLIND
            report.status = BLIND
            report.hypotheses = _lead_hypotheses(source)
            report.blind_spots.append(
                f"no model could be derived: {type(exc).__name__}: {exc}")
            report.note = ("the scanner can still read this tree, but no model "
                           "here can execute it: every language front end was "
                           "tried. The next step is `blackheart model-gaps "
                           "--escalate`, which hands each unmodelled construct to "
                           "Slither/Wake/Halmos/Echidna/Medusa or the solc AST "
                           "front end -- a hand-off, not a footnote; nothing here "
                           "is called clean")
            for hypothesis in report.hypotheses:
                key = hypothesis.lever.value
                report.levers[key] = report.levers.get(key, 0) + 1
            return report
        report.tier = EXECUTABLE
        report.model = f"{model.kind}:{model.name}"
        report.language = model.language
        report.target = model.target
        report.hypotheses = derive(model.target, path=source, name=model.name)
        with _formulation_authority(compatibility, model.target):
            falsify(report, model.target, depth=depth, budget=budget,
                    flash_depth=flash_depth, widen=widen)

    for hypothesis in report.hypotheses:
        key = hypothesis.lever.value
        report.levers[key] = report.levers.get(key, 0) + 1
        if not hypothesis.evidence:
            report.blind_spots.append(
                f"a {hypothesis.lever.value} hypothesis carried no evidence and "
                "is dropped")
            hypothesis.verdict = UNTESTABLE
            hypothesis.blind_spot = "derived without a structural fact"
    if report.found:
        report.status = FALSIFIED
    elif report.tier == BLIND:
        report.status = BLIND
    elif report.untestable:
        report.status = "LEADS_ONLY"
    else:
        report.status = HELD
        report.note = ("no candidate broke inside the printed bound; a bounded "
                       "negative is not a clean target")
    if not report.levers:
        report.blind_spots.append("no lever could be derived from this target")
    return report


def _lead_hypotheses(source: str) -> list[Hypothesis]:
    """Leads for a tree no model can execute, each named UNTESTABLE."""
    from ..scan import scan_tree as _scan

    hypotheses: list[Hypothesis] = []
    try:
        flags = list(_scan(source).flags)[:20]
    except Exception:
        return hypotheses
    for flag in flags:
        hypotheses.append(Hypothesis(
            Lever.INPUT, getattr(flag, "file", source) or source,
            getattr(flag, "message", "") or getattr(flag, "rule_id", "a rule fired"),
            evidence=[f"{getattr(flag, 'file', '')}:{getattr(flag, 'line', 0)}"],
            engine="scanner only",
            verdict=UNTESTABLE,
            blind_spot="the stack has no executable model, so the lead cannot be falsified"))
    return hypotheses
