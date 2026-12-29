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
from .ingest.model_gap import ModelGapProfile, classify_statement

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
    """Install what can be installed, run the mapped engines, record what happened.

    ``install`` is the consent gate for the repository's own installers; without
    it the ledger names the exact command. ``stage_runner`` and ``install_runner``
    are injectable so the whole path is testable with no tool and no network.
    """
    ledger = plan(profile, resolver=resolver, languages=languages)
    if not ledger.constructs:
        return ledger
    if ledger.status == "NO_REMEDY":
        return ledger

    if install:
        from .toolchain.autoprovision import provision

        ledger.install = provision(source, install=True, runner=install_runner,
                                   resolver=resolver,
                                   allow_repo_installer=allow_repo_installer)
        ledger.constructs = plan(profile, resolver=resolver,
                                 languages=languages).constructs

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

    report = runner(compatibility=compatibility, engines=tuple(engines),
                    target_component=target_component,
                    repository=repository, commit=commit)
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
