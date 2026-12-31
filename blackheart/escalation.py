"""Every shape the model cannot read names the remedy that reads it.

The model-gap profiler (:mod:`blackheart.ingest.model_gap`) names the constructs a
tree is written in and the model cannot execute -- ``value-array-local``,
``unresolved-internal-call``, ``inline-assembly`` and the rest. Naming a gap is
half the work; the other half is that the gap must carry the thing that *can*
read it, and the run must be able to install that thing and continue.

This module is that half. It adds **no engine**: a remedy is either

* ``engine:<name>`` -- an adapter already registered in
  :data:`blackheart.engines.ENGINE_ADAPTERS` (slither, wake, halmos, echidna,
  medusa), run through the existing compatibility gate by
  :func:`blackheart.engines.stage.run_engine_stage`; or
* ``front-end:<name>`` -- a reader the repository already has and that needs no
  install (the solc AST front end, the protocol composition), which reads the
  construct by construction.

Three properties are load-bearing and each is tested:

1. **Complete.** Every construct :func:`classify_statement` can return has at
   least one remedy. ``blackheart doctor`` fails on a construct with none, so the
   map cannot silently fall behind the classifier.
2. **Planned, always.** :func:`plan` needs no tool, no network and no record: a
   verdict that leaves the model incomplete carries the remedy for every gap, so
   the operator is never told "unmodelled" without being told what reads it.
3. **Escalated, never silently clean.** :func:`escalate` installs what it can
   (through the repository's own pinned installers), runs the mapped engines
   behind the gate, and records each engine's own state. A gap whose engines are
   all ``MISSING``/``BLOCKED`` stays a gap -- it is not closed by trying.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from .engines import ENGINE_ADAPTERS
from .engines.solidity.base import resolve_tool
from .ingest.model_gap import (CONSTRUCT_BLINDS, ModelGapProfile,
                               classify_statement)

#: Front ends the repository already ships. A front end needs no install: it is
#: a reader, and it is the honest remedy for a *parser* gap.
FRONT_ENDS: dict[str, str] = {
    "ast": "blackheart ingest --ast / pipeline --source --compiler-ast",
    "protocol": "pipeline --source --protocol (composes the callee into the model)",
    "ast-synth": "blackheart ast-synth (walks the solc AST statement by statement)",
    "vyper-synth": "ingest --language vyper (translates to the same model)",
}

#: What each construct needs, in preference order. An ``engine:`` remedy is run
#: through the gate and installable; a ``front-end:`` remedy is always available.
#:
#: The mapping is a claim about *reading*, not about detecting: slither parses
#: arrays, loops and assembly that the lexer refuses, so it reads the construct
#: even when its own detector has nothing to say about it.
SHAPE_REMEDIES: dict[str, tuple[str, ...]] = {
    # -- parser gaps: the compiler AST reads what the lexer refused ---------- #
    "unknown-identifier": ("front-end:ast", "engine:slither"),
    "type-expression": ("front-end:ast", "engine:slither"),
    "bytes-literal": ("front-end:ast", "engine:slither"),
    "unknown-guard-identifier": ("front-end:ast", "engine:slither"),
    "opaque-deployment-value": ("front-end:ast", "engine:slither"),
    "loop-bound-keyword": ("front-end:ast", "front-end:vyper-synth"),
    "safeerc20-library-call": ("front-end:protocol", "engine:slither"),
    # -- structure the lexer cannot follow ---------------------------------- #
    "unresolved-internal-call": ("engine:slither", "engine:wake"),
    "unmodelled-helper-call": ("engine:slither", "engine:wake"),
    "return-of-unresolved-call": ("engine:slither", "engine:wake"),
    "value-array-local": ("engine:slither", "engine:wake"),
    "value-array-write": ("engine:slither", "engine:wake"),
    "struct-literal-write": ("engine:slither", "engine:wake"),
    "tuple-destructure": ("front-end:ast", "engine:slither"),
    "struct-field-from-call": ("engine:slither", "engine:wake"),
    "delete-nested-mapping": ("engine:slither", "engine:wake"),
    "membership-guard": ("engine:slither", "engine:wake"),
    "raw-call": ("engine:slither", "engine:wake"),
    "try-catch": ("engine:slither", "engine:wake"),
    "break-continue": ("engine:slither", "front-end:ast"),
    # -- shapes only a different semantics reads ---------------------------- #
    "inline-assembly": ("engine:halmos", "engine:wake", "front-end:ast"),
    "unbounded-loop": ("engine:echidna", "engine:medusa", "engine:slither"),
    # -- the bucket nobody can act on -------------------------------------- #
    "other": ("engine:slither", "engine:wake"),
}

#: Model-coverage gaps (a function or a call edge the model refused) speak a
#: different vocabulary from statement constructs. These are the same readers,
#: named for the shape the coverage ledger reports.
COVERAGE_REMEDIES: dict[str, tuple[str, ...]] = {
    "external-call": ("front-end:protocol", "engine:slither"),
    "unresolved-receiver": ("front-end:protocol", "engine:slither"),
    "unresolved-call": ("front-end:protocol", "engine:slither"),
    "unmodelled-function": ("front-end:ast-synth", "engine:slither",
                            "engine:wake"),
    "delegatecall": ("engine:slither",),
}
SHAPE_REMEDIES.update(COVERAGE_REMEDIES)


def classify_coverage_gap(kind: str, reason: str) -> str:
    """Name a *coverage* gap in the remedy table's vocabulary.

    ``ModelCoverage`` groups a function refusal and a call edge by its own
    reason ("calls internal function '_walk' ..."), not by a statement
    construct. The mapping is what lets one remedy table answer for both.
    """
    text = (reason or "").lower()
    if "delegatecall" in text:
        return "delegatecall"
    if kind == "function":
        if "internal function" in text:
            return "unresolved-internal-call"
        if "external" in text:
            return "external-call"
        return "unmodelled-function"
    if "external" in text:
        return "external-call"
    if "receiver" in text:
        return "unresolved-receiver"
    return "unresolved-call"


def plan_coverage(gaps: Any, *,
                  resolver: Optional[Callable[[str], bool]] = None,
                  languages: tuple[str, ...] = ()) -> EscalationLedger:
    """The remedy for every gap in a model-coverage ledger.

    ``plan`` answers a statement profile; this answers the ledger the pipeline
    already carries, so a function or call edge the model refused is never
    reported without the reader that covers it.
    """
    groups: dict[str, dict[str, Any]] = {}
    for gap in gaps or ():
        kind = str(gap.get("kind", ""))
        reason = str(gap.get("reason") or gap.get("callee_op")
                     or gap.get("name") or "")
        if kind == "statement" and gap.get("statement"):
            construct = classify_statement(str(gap["statement"]))
        else:
            construct = classify_coverage_gap(kind, reason)
        row = groups.setdefault(construct, {
            "count": 0,
            "blinds": tuple(CONSTRUCT_BLINDS.get(construct, ("*",))),
            "example": "",
        })
        row["count"] += 1
        if not row["example"]:
            row["example"] = (
                f"{gap.get('path', '')}:{gap.get('line', '')}"
                if gap.get("path") else str(gap.get("evidence") or reason))
    if not groups:
        return EscalationLedger(constructs=(), status="NO_GAP",
                                detail="the model read every reachable item")
    constructs = tuple(
        ConstructPlan(
            construct, row["count"], row["blinds"],
            tuple(_remedy(spec, resolver)
                  for spec in SHAPE_REMEDIES.get(construct, ())
                  if _supported(spec, languages)))
        for construct, row in sorted(groups.items(),
                                     key=lambda item: (-item[1]["count"], item[0]))
    )
    if any(not c.remedies for c in constructs):
        missing = ", ".join(c.construct for c in constructs if not c.remedies)
        return EscalationLedger(constructs=constructs, status="NO_REMEDY",
                                detail=f"no remedy is mapped for: {missing}")
    engines = sorted({e for c in constructs for e in c.engines})
    return EscalationLedger(
        constructs=constructs, status="PLANNED",
        detail=(f"{len(constructs)} construct(s) mapped to {len(engines)} "
                f"engine(s) and "
                f"{len({f for c in constructs for f in c.front_ends})} front "
                f"end(s)"))

def engines_for_language(language: str) -> frozenset[str]:
    """The registered engines the verified toolchain names for ``language``.

    Derived from :func:`blackheart.toolchain.registry`, never hardcoded: a tree
    that is Vyper must not be handed a Solidity-only engine, and a tool the
    registry stops documenting stops being offered. An unknown language offers
    nothing, which is honest -- the plan then says so instead of guessing.
    """
    from .toolchain import registry

    data = registry(language)
    names: set[str] = set()
    for entry in data.get("languages", ()):
        for tool in entry.get("tools", ()):
            name = str(tool.get("name", "")).lower()
            if name in ENGINE_ADAPTERS:
                names.add(name)
    return frozenset(names)


#: Front ends by language: the reader the repository already has for that stack.
LANGUAGE_FRONT_ENDS: dict[str, tuple[str, ...]] = {
    "solidity": ("ast", "ast-synth", "protocol"),
    "vyper": ("vyper-synth", "ast"),
    "rust": (),
    "go": (),
}


#: Engine states that mean the engine actually executed. ``PARTIAL`` is a real
#: run with declared gaps, so it counts as an attempt -- and its state is carried
#: verbatim, because "ran, partially" is not "read the construct".
_RAN = frozenset({"COMPLETED", "PASSED", "FAILED", "PARTIAL"})
#: States that mean the engine did not execute at all.
_NOT_RUN = frozenset({"MISSING", "UNSUPPORTED", "CONFIGURATION_ERROR", "CANCELLED",
                      "BLOCKED", "UNAVAILABLE", "TIMEOUT", "UNMODELLED"})


@dataclass(frozen=True)
class Remedy:
    kind: str            # "engine" | "front-end"
    name: str
    available: bool
    detail: str = ""

    def to_dict(self) -> dict:
        out = {"kind": self.kind, "name": self.name, "available": self.available}
        if self.detail:
            out["detail"] = self.detail
        return out


@dataclass(frozen=True)
class ConstructPlan:
    construct: str
    count: int
    blinds: tuple[str, ...]
    remedies: tuple[Remedy, ...]

    @property
    def engines(self) -> tuple[str, ...]:
        return tuple(r.name for r in self.remedies if r.kind == "engine")

    @property
    def front_ends(self) -> tuple[str, ...]:
        return tuple(r.name for r in self.remedies if r.kind == "front-end")

    def to_dict(self) -> dict:
        return {"construct": self.construct, "count": self.count,
                "blinds": list(self.blinds),
                "remedies": [r.to_dict() for r in self.remedies]}


@dataclass
class Attempt:
    """One engine run, with that engine's own state -- never upgraded here."""

    engine: str
    state: str
    invoked: bool = False
    detail: str = ""
    leads: int = 0
    constructs: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"engine": self.engine, "state": self.state,
                "invoked": self.invoked, "detail": self.detail,
                "leads": self.leads, "constructs": list(self.constructs)}


@dataclass
class EscalationLedger:
    constructs: tuple[ConstructPlan, ...] = ()
    attempts: tuple[Attempt, ...] = ()
    install: dict = field(default_factory=dict)
    status: str = "NOT_RUN"
    detail: str = ""

    @property
    def unremedied(self) -> tuple[ConstructPlan, ...]:
        return tuple(c for c in self.constructs if not c.remedies)

    @property
    def unclosed(self) -> tuple[ConstructPlan, ...]:
        """Constructs whose engines all failed to run."""
        ran = {a.engine for a in self.attempts if a.invoked and a.state in _RAN}
        return tuple(c for c in self.constructs
                     if c.engines and not (set(c.engines) & ran))

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "detail": self.detail,
            "constructs": [c.to_dict() for c in self.constructs],
            "attempts": [a.to_dict() for a in self.attempts],
            "install": self.install,
            "unremedied": [c.construct for c in self.unremedied],
            "unclosed": [c.construct for c in self.unclosed],
            "note": ("an engine that ran and found nothing is not a proof of "
                     "safety; a construct whose engines are all MISSING or "
                     "BLOCKED stays a gap"),
        }


def _remedy(spec: str, resolver: Optional[Callable[[str], bool]] = None) -> Remedy:
    kind, _, name = spec.partition(":")
    if kind == "front-end":
        return Remedy(kind, name, True, FRONT_ENDS.get(name, ""))
    if kind != "engine" or name not in ENGINE_ADAPTERS:
        return Remedy(kind or "unknown", name, False,
                      "not a registered engine or front end")
    probe = resolver or (lambda tool: resolve_tool(tool) is not None)
    available = bool(probe(name))
    return Remedy(kind, name, available,
                  "" if available else "not installed; install: blackheart engines bootstrap")


def _supported(spec: str, languages: tuple[str, ...]) -> bool:
    """Whether ``spec`` is offered for this stack. No languages = offer all."""
    if not languages:
        return True
    kind, _, name = spec.partition(":")
    for language in languages:
        if kind == "engine" and name in engines_for_language(language):
            return True
        if kind == "front-end" and name in LANGUAGE_FRONT_ENDS.get(language, ()):
            return True
    return False


def plan(profile: ModelGapProfile, *,
         resolver: Optional[Callable[[str], bool]] = None,
         languages: tuple[str, ...] = ()) -> EscalationLedger:
    """The remedy for every gap in a profile. No tool is run, no record needed.

    ``languages`` narrows the remedies to the engines and front ends the verified
    toolchain documents *for that stack*, so a Vyper tree is never handed a
    Solidity-only engine. A construct left with no remedy in that language is
    ``NO_REMEDY`` for the stack -- a real gap, never a silent pass.
    """
    constructs = tuple(
        ConstructPlan(gap.construct, gap.count, gap.blinds,
                      tuple(_remedy(spec, resolver) for spec in
                            SHAPE_REMEDIES.get(gap.construct, ())
                            if _supported(spec, languages)))
        for gap in profile.gaps
    )
    # A clean *statement* surface is not a complete model: a refused function or
    # call edge is a gap with its own reader, and it used to read as NO_GAP.
    if profile.unmodelled_functions:
        reasons = (profile.unmodelled_reasons
                   or (("an operation the model refused", profile.unmodelled_functions),))
        extra = tuple(
            ConstructPlan(
                construct, int(count),
                tuple(CONSTRUCT_BLINDS.get(construct, ("*",))),
                tuple(_remedy(spec, resolver)
                      for spec in SHAPE_REMEDIES.get(construct, ())
                      if _supported(spec, languages)))
            for construct, count in
            ((classify_coverage_gap("function", reason), count)
             for reason, count in reasons))
        constructs = constructs + extra
    if not constructs:
        # A clean gap list is only clean if something was read. An empty profile
        # from a tree the profiler never opened is NOT_PROFILED, never NO_GAP --
        # "no unmodelled statement" over zero operations is the worst verdict
        # this repository can print.
        if not profile.functions_total and not profile.statement_gaps:
            return EscalationLedger(
                constructs=(), status="NOT_PROFILED",
                detail=("nothing was read from this tree, so there is no gap list "
                        "to escalate -- this is not a clean surface"))
        return EscalationLedger(constructs=(), status="NO_GAP",
                                detail="the model read every statement in the "
                                       "reachable surface")
    if any(not c.remedies for c in constructs):
        missing = ", ".join(c.construct for c in constructs if not c.remedies)
        return EscalationLedger(constructs=constructs, status="NO_REMEDY",
                                detail=f"no remedy is mapped for: {missing}")
    engines = sorted({e for c in constructs for e in c.engines})
    return EscalationLedger(
        constructs=constructs, status="PLANNED",
        detail=(f"{len(constructs)} construct(s) mapped to "
                f"{len(engines)} engine(s) and "
                f"{len({f for c in constructs for f in c.front_ends})} front end(s); "
                f"run with --run"))


def escalate_plan(source: str, ledger: EscalationLedger, *,
                  compatibility: Any = None,
                  install: bool = False,
                  languages: tuple[str, ...] = (),
                  target_component: str = "",
                  repository: str = "",
                  commit: str = "",
                  resolver: Optional[Callable[[str], bool]] = None,
                  stage_runner: Optional[Callable[..., Any]] = None,
                  install_runner: Optional[Callable[[str], int]] = None,
                  allow_repo_installer: bool = False) -> EscalationLedger:
    """Install the mapped engines, run them, record what happened.

    ``install`` is the consent gate: each missing engine is installed through
    the repository's own pinned recipe (``toolchain.ensure.ensure_tool``), which
    re-resolves the binary before it is believed -- a command that exits zero
    but leaves the tool unresolvable is not installed. A front end needs no
    install. ``stage_runner`` and ``install_runner`` are injectable so the whole
    path is testable with no tool and no network.
    """
    if not ledger.constructs:
        return ledger
    if ledger.status == "NO_REMEDY":
        return ledger

    if install:
        from .toolchain.ensure import ensure_tool

        results: dict[str, dict] = {}
        for name in sorted({e for c in ledger.constructs for e in c.engines}):
            remedy = next((r for c in ledger.constructs for r in c.remedies
                           if r.kind == "engine" and r.name == name), None)
            if remedy is None or remedy.available:
                continue
            try:
                if install_runner is not None:
                    results[name] = {"exit": int(install_runner(name))}
                else:
                    results[name] = {"installed": bool(ensure_tool(name))}
            except Exception as exc:  # noqa: BLE001 -- a failure is a named gap
                results[name] = {"error": f"{type(exc).__name__}: {exc}"}
        ledger.install = {"engines": results}
        # A binary may have appeared; the plan says so before anything runs.
        ledger.constructs = tuple(
            ConstructPlan(
                c.construct, c.count, c.blinds,
                tuple(_remedy(spec, resolver)
                      for spec in SHAPE_REMEDIES.get(c.construct, ())
                      if _supported(spec, languages)))
            for c in ledger.constructs)

    engines = sorted({e for c in ledger.constructs for e in c.engines})
    if not engines:
        ledger.status = "FRONT_END_ONLY"
        ledger.detail = ("every gap has a front end and no engine; re-read the "
                         "tree with the front end named in the plan")
        return ledger

    runner = stage_runner
    if runner is None:
        from .engines.stage import run_engine_stage

        def runner(**kwargs: Any) -> Any:  # type: ignore[misc]
            return run_engine_stage(source, **kwargs)

    try:
        report = runner(compatibility=compatibility, engines=tuple(engines),
                        target_component=target_component,
                        repository=repository, commit=commit)
    except Exception as exc:  # noqa: BLE001 -- a refused reader is a named gap
        ledger.status = "BLOCKED"
        ledger.detail = (f"the reader could not run: {type(exc).__name__}: {exc}")
        return ledger
    attempts: list[Attempt] = []
    for entry in getattr(report, "entries", ()):
        engine = getattr(entry, "engine", "")
        state = str(getattr(entry, "state", ""))
        attempts.append(Attempt(
            engine=engine, state=state, invoked=bool(getattr(entry, "invoked", False)),
            detail=str(getattr(entry, "detail", "")),
            leads=len(getattr(entry, "findings", ()) or ()),
            constructs=tuple(c.construct for c in ledger.constructs
                             if engine in c.engines)))
    ledger.attempts = tuple(attempts)
    ran = [a for a in ledger.attempts if a.invoked]
    closed = {c.construct for c in ledger.constructs
              if set(c.engines) & {a.engine for a in ledger.attempts
                                   if a.invoked and a.state in _RAN}}
    if not ran:
        ledger.status = "BLOCKED"
        ledger.detail = ("no mapped engine ran; each one reports its own reason "
                         "(install it, or bind a compatibility record)")
    elif len(closed) == len(ledger.constructs):
        ledger.status = "ESCALATED"
        ledger.detail = (f"{len(ran)} engine(s) ran over {len(ledger.constructs)} "
                         f"construct(s); leads are leads, not findings")
    else:
        ledger.status = "PARTIAL"
        ledger.detail = (f"{len(ledger.constructs) - len(closed)} construct(s) "
                         f"still have no engine that ran")
    return ledger


def escalate(source: str, profile: ModelGapProfile, *,
             compatibility: Any = None,
             install: bool = False,
             languages: tuple[str, ...] = (),
             target_component: str = "",
             repository: str = "",
             commit: str = "",
             resolver: Optional[Callable[[str], bool]] = None,
             stage_runner: Optional[Callable[..., Any]] = None,
             install_runner: Optional[Callable[[str], int]] = None,
             allow_repo_installer: bool = False) -> EscalationLedger:
    """Plan a statement profile, then install and run its remedies."""
    return escalate_plan(
        source, plan(profile, resolver=resolver, languages=languages),
        compatibility=compatibility, install=install, languages=languages,
        target_component=target_component, repository=repository, commit=commit,
        resolver=resolver, stage_runner=stage_runner,
        install_runner=install_runner,
        allow_repo_installer=allow_repo_installer)


def render(ledger: EscalationLedger) -> str:
    lines = [f"escalation: {ledger.status}" + (f" -- {ledger.detail}" if ledger.detail else "")]
    if ledger.install:
        lines.append(f"install: {ledger.install.get('status', '?')} "
                     f"({len(ledger.install.get('installed') or [])} installed, "
                     f"{len(ledger.install.get('failed') or [])} failed, "
                     f"{len(ledger.install.get('manual') or [])} manual)")
    for c in ledger.constructs:
        engines = ", ".join(
            f"{r.name}{'' if r.available else ' (missing)'}"
            for r in c.remedies if r.kind == "engine")
        fronts = ", ".join(r.name for r in c.remedies if r.kind == "front-end")
        parts = []
        if engines:
            parts.append(f"engines: {engines}")
        if fronts:
            parts.append(f"front ends: {fronts}")
        lines.append(f"  {c.count:4}  {c.construct:26} {'; '.join(parts) or 'NO REMEDY'}")
    for a in ledger.attempts:
        lines.append(f"  ran  {a.engine:10} {a.state:12} invoked={a.invoked} "
                     f"leads={a.leads}" + (f" -- {a.detail}" if a.detail else ""))
    return "\n".join(lines)


def unremedied_constructs() -> tuple[str, ...]:
    """Constructs the classifier can emit with no remedy (the doctor's check).

    Enumerated from the classifier's own vocabulary, so a construct added there
    without a remedy fails the doctor instead of disappearing into the ``other``
    bucket at plan time.
    """
    return tuple(sorted(c for c in CONSTRUCTS if not SHAPE_REMEDIES.get(c)))


#: Every construct ``classify_statement`` can return. Kept beside the classifier's
#: contract: ``tests/test_escalation.py`` fails if the two disagree.
CONSTRUCTS: tuple[str, ...] = (
    "unknown-guard-identifier", "opaque-deployment-value", "safeerc20-library-call",
    "unmodelled-helper-call", "loop-bound-keyword", "unbounded-loop",
    "break-continue", "try-catch", "inline-assembly", "bytes-literal",
    "type-expression", "unknown-identifier", "return-of-unresolved-call",
    "delete-nested-mapping", "raw-call", "membership-guard", "value-array-local",
    "value-array-write", "unresolved-internal-call", "struct-literal-write", "other",
    "tuple-destructure", "struct-field-from-call",
)


def classify(statement: str) -> str:
    """The classifier, re-exported so callers do not reach into ``ingest``."""
    return classify_statement(statement)
