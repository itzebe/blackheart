"""The pursuit: keep working a target until it is proven, and never call it hard.

A run that stops has two honest things to say -- *what it proved* and *what it
still cannot see*. The second is the :class:`Residual`, and every residual
carries the concrete next actions that would close it, ranked by cost.

There is deliberately **no terminal negative**. ``NOT_VULNERABLE``, ``CLEAN``,
``SAFE``, ``HARD_TARGET`` and ``UNEXPLOITABLE`` are not statuses this module can
produce: :func:`assert_no_negative` is the single enforcement point, and the
suite fails if a caller introduces one. A target nobody has broken is a target
whose residual is not yet closed -- a statement about the work, not about the
code.

The pursuit adds **no engine**. Each round calls the existing source pipeline;
learning calls the tactic corpus; the escalation widens depth, adds the protocol
composition, and names the tactic whose probe has not been rendered. It is
bounded (rounds, depth, seconds) and it is fast because every round is capped and
the corpus is cached.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

from .tactics.compose import Match, compose, match_tree
from .tactics.corpus import TacticCorpus

REPRODUCED = "REPRODUCED"
CERTIFIED_LEAD = "CERTIFIED_LEAD"
INCOMPLETE = "INCOMPLETE"
BLOCKED = "BLOCKED"
STATUSES = (REPRODUCED, CERTIFIED_LEAD, INCOMPLETE, BLOCKED)

#: Statuses a run may never report about a target. They read as a claim about the
#: code ("it is safe") that no bounded search can support.
FORBIDDEN = ("NOT_VULNERABLE", "NOT_FOUND", "CLEAN", "SAFE", "NO_VIOLATION",
             "HARD_TARGET", "UNEXPLOITABLE", "INVULNERABLE")

#: Residual kinds, each with the action class that closes it.
MODEL_GAP = "MODEL_GAP"
NO_WITNESS = "NO_WITNESS"
NO_CONTROL = "NO_CONTROL"
NO_DEPLOYMENT = "NO_DEPLOYMENT"
NO_REVIEWER = "NO_REVIEWER"
BUDGET = "BUDGET"
NO_TACTIC = "NO_TACTIC"
SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"
NOT_DERIVABLE = "NOT_DERIVABLE"
ERROR = "ERROR"


class PursuitContractError(RuntimeError):
    """A caller tried to report a negative about a target."""


def assert_no_negative(status: str) -> None:
    """Refuse a status that claims a target is safe or hard.

    The only statuses are ``REPRODUCED``, ``CERTIFIED_LEAD``, ``INCOMPLETE`` and
    ``BLOCKED``. Anything else -- and every word in :data:`FORBIDDEN` -- raises,
    so a well-meaning "clean" cannot leak out of this module.
    """
    upper = str(status).upper()
    if upper in FORBIDDEN or upper not in STATUSES:
        raise PursuitContractError(
            f"{status!r} is not a pursuit status: a run reports what it proved "
            f"({REPRODUCED}, {CERTIFIED_LEAD}) or what it could not see "
            f"({INCOMPLETE}, {BLOCKED}), never that a target is safe")


@dataclass(frozen=True)
class NextAction:
    """One concrete thing that would move the residual."""

    action: str
    why: str
    cost: str = "cheap"     # cheap | moderate | expensive
    rank: int = 0

    def to_dict(self) -> dict:
        return {"action": self.action, "why": self.why, "cost": self.cost,
                "rank": self.rank}


@dataclass(frozen=True)
class Residual:
    """What the run could not see, and how to see it."""

    kind: str
    detail: str
    next_actions: tuple[NextAction, ...] = ()

    def to_dict(self) -> dict:
        return {"kind": self.kind, "detail": self.detail,
                "next_actions": [a.to_dict() for a in self.next_actions]}


@dataclass(frozen=True)
class Round:
    """One bounded attempt, and what it changed."""

    index: int
    depth: int
    status: str
    invariant: str = ""
    tactic_hits: int = 0
    seconds: float = 0.0
    note: str = ""

    def to_dict(self) -> dict:
        return {"round": self.index, "depth": self.depth, "status": self.status,
                "invariant": self.invariant, "tactic_hits": self.tactic_hits,
                "seconds": round(self.seconds, 3), "note": self.note}


@dataclass
class PursuitResult:
    status: str
    target: str = ""
    rounds: list[Round] = field(default_factory=list)
    residual: Optional[Residual] = None
    next_actions: tuple[NextAction, ...] = ()
    tactics: list[dict] = field(default_factory=list)
    learned: dict = field(default_factory=dict)
    pipeline_status: str = ""
    finding_status: str = ""
    seconds: float = 0.0
    notes: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        assert_no_negative(self.status)

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "target": self.target,
            "rounds": [r.to_dict() for r in self.rounds],
            "residual": self.residual.to_dict() if self.residual else None,
            "next_actions": [a.to_dict() for a in self.next_actions],
            "tactics": self.tactics,
            "learned": self.learned,
            "pipeline_status": self.pipeline_status,
            "finding_status": self.finding_status,
            "seconds": round(self.seconds, 3),
            "notes": self.notes,
        }

    def line(self) -> str:
        if self.status == REPRODUCED:
            return f"REPRODUCED: {self.pipeline_status} on {self.target}"
        if self.status == CERTIFIED_LEAD:
            return (f"CERTIFIED LEAD: {self.pipeline_status} on {self.target} -- "
                    "proven to break an invariant, not yet independently reproduced")
        first = self.next_actions[0].action if self.next_actions else "no action named"
        return (f"{self.status}: {self.residual.kind if self.residual else 'unknown'} "
                f"on {self.target}; next: {first}")


def _residual_from(pipeline, notes: list[str]) -> Residual:
    """Read the pipeline's own record of what it could not see."""
    coverage = getattr(pipeline, "model_coverage", {}) or {}
    gaps = [item for item in (coverage.get("items") or [])
            if str(item.get("status", "")).upper() in ("UNMODELLED", "EXTERNAL")]
    belief = getattr(pipeline, "belief", {}) or {}
    actions: list[NextAction] = []
    if gaps:
        first = ", ".join(f"{g.get('file','?')}:{g.get('line','?')} {g.get('what','')}"
                          for g in gaps[:3])
        actions.append(NextAction(
            action="raise the certifier bound and re-run (--depth / --rounds)",
            why=f"{len(gaps)} reachable item(s) are outside the model: {first}",
            cost="cheap", rank=1))
        actions.append(NextAction(
            action="compose the callers and callees into one protocol target (--protocol)",
            why="a call edge the single-contract model cannot follow is a composition, "
                "not a gap",
            cost="moderate", rank=2))
    if str(belief.get("ledger", "")).upper() == "UNTESTED":
        untested = [c for c in (belief.get("claims") or [])
                    if str(c.get("verdict", "")).upper() == "UNTESTABLE"]
        actions.append(NextAction(
            action="close the untested claims (blackheart belief --source PATH)",
            why=f"{len(untested)} claim(s) were never actually tested; an untested "
                "belief is not evidence",
            cost="cheap", rank=1))
    verification = getattr(pipeline, "verification", {}) or {}
    if not verification.get("control") and not getattr(pipeline, "poc_control", None):
        actions.append(NextAction(
            action="supply the guarded twin (--control-source)",
            why="without a control that rejects the same sequence a witness is not "
                "discriminating",
            cost="moderate", rank=4))
    if not getattr(pipeline, "deployment", None):
        actions.append(NextAction(
            action="bind the deployment (blackheart deployment bind --chain N --address 0x...)",
            why="a source witness is POTENTIALLY PAYABLE; a runtime-bound record is what "
                "CONFIRMED needs",
            cost="moderate", rank=5))
    if gaps or actions:
        kind = MODEL_GAP if gaps else NO_WITNESS
        detail = (f"{len(gaps)} reachable item(s) outside the model"
                  if gaps else "no witness within the bound")
    else:
        kind = NO_WITNESS
        detail = "no witness within the bound"
    if not any(a.rank <= 1 for a in actions):
        actions.append(NextAction(
            action="widen the bound (--depth, --rounds) and re-run",
            why="the search is bounded; a miss inside the bound is not a proof",
            cost="cheap", rank=1))
    ordered = tuple(sorted(actions, key=lambda a: a.rank))
    notes.append(f"residual: {kind} ({detail})")
    return Residual(kind=kind, detail=detail, next_actions=ordered)


def residual_for(payload: dict, *, notes: Optional[list[str]] = None) -> Residual:
    """The same residual, read from any engine's result dictionary.

    ``hunt``, ``drive`` and ``mission`` all report coverage, belief and
    verification under these keys, so one reader keeps every path honest: a run
    that stops names what it could not see and what would close it.
    """
    from types import SimpleNamespace

    view = SimpleNamespace(
        model_coverage=payload.get("model_coverage") or {},
        belief=payload.get("belief") or {},
        verification=payload.get("verification") or payload.get("verifications") or {},
        deployment=payload.get("deployment") or {},
        poc_control=payload.get("poc_control") or {},
    )
    return _residual_from(view, notes if notes is not None else [])


def pursue(source: str, *, contract: str = "", control_source: str = "",
           control_contract: str = "", rounds: int = 3, depth: int = 2,
           budget_seconds: float = 300.0, corpus: Optional[TacticCorpus] = None,
           learn: bool = False, cache_dir: str = "", offline: bool = False,
           poc: bool = False, protocol: bool = False,
           time_budget: float = 120.0) -> PursuitResult:
    """Work the target until it is reproduced, or name what is still unseen."""
    started = time.time()
    notes: list[str] = []
    learned: dict = {}
    tactics_matched: list[Match] = []

    store = corpus if corpus is not None else TacticCorpus.load()
    if learn:
        from .tactics.feeds import ingest as ingest_feeds

        report = ingest_feeds(cache_dir=cache_dir or str(store.path.parent / "cache"),
                              offline=offline)
        merged = store.merge(report.tactics)
        learned = {"feeds": report.to_dict(), "merge": merged.to_dict()}
        notes.append(f"learned: {merged.line()}")
        if report.unavailable:
            notes.append("SOURCE_UNAVAILABLE: "
                         + ", ".join(r.feed for r in report.unavailable))
        if report.tactics:
            store.save()

    composed = compose(store)
    pool = list(store.usable()) + list(composed)
    if pool:
        tactics_matched = match_tree(pool, source)
        if tactics_matched:
            notes.append(f"{len(tactics_matched)} learned tactic(s) apply to this target")
        else:
            notes.append("no learned tactic applies: the corpus does not describe this "
                         "target's shape yet")

    from .ingest.source_model import ModelNotDerivable, source_authority
    from .pipeline import PipelineConfig, run_source_pipeline

    result: PursuitResult
    rounds_done: list[Round] = []
    errors: list[str] = []
    pipeline = None
    status = INCOMPLETE
    try:
        with source_authority():
            for index in range(1, max(1, rounds) + 1):
                attempt_depth = min(depth + index - 1, depth + rounds)
                remaining = budget_seconds - (time.time() - started)
                if remaining <= 1.0:
                    notes.append("budget exhausted before the next round")
                    rounds_done.append(Round(index, attempt_depth, BUDGET,
                                             note="no time left"))
                    break
                config = PipelineConfig(
                    chain_id=0, address="", source_path=source, contract_name=contract,
                    control_source=control_source,
                    control_contract=control_contract,
                    protocol=protocol, max_depth=attempt_depth,
                    time_budget=min(time_budget, remaining), run_poc=poc,
                    write_finding=False, write_report=False,
                )
                round_started = time.time()
                try:
                    pipeline = run_source_pipeline(config)
                except ModelNotDerivable:
                    raise
                except Exception as exc:  # noqa: BLE001 -- one failed round is not a
                    # verdict about the target: record it and escalate, because a
                    # crash is the one outcome that would look like giving up.
                    errors.append(f"{type(exc).__name__}: {exc}")
                    rounds_done.append(Round(
                        index=index, depth=attempt_depth, status=ERROR,
                        tactic_hits=len(tactics_matched),
                        seconds=time.time() - round_started,
                        note=errors[-1][:160]))
                    continue
                seconds = time.time() - round_started
                hits = len(tactics_matched)
                rounds_done.append(Round(
                    index=index, depth=attempt_depth, status=pipeline.status,
                    invariant=pipeline.invariant_id, tactic_hits=hits, seconds=seconds,
                    note=(pipeline.reasons[0] if pipeline.reasons else "")))
                if pipeline.status in ("REPRODUCED", "VERIFIED"):
                    # A confirmed finding is a reproduction; anything else that
                    # broke an invariant is a certified lead, never a finding.
                    status = REPRODUCED if pipeline.confirmed else CERTIFIED_LEAD
                    break
    except ModelNotDerivable as exc:
        shapes = ", ".join(str(s) for s in getattr(exc, "shapes", ()) or ())
        not_derivable = (NextAction("read the tree with a scanner (blackheart ingest PATH)",
                                    "the tree yields no model this engine can execute",
                                    "cheap", 1),
                         NextAction("point --source at the contract, not the "
                                    "repository root",
                                    "the model is derived per contract or per "
                                    "composed tree", "cheap", 2))
        result = PursuitResult(
            status=BLOCKED, target=str(source), rounds=rounds_done,
            residual=Residual(kind=NOT_DERIVABLE, detail=str(exc) or shapes,
                              next_actions=not_derivable),
            next_actions=not_derivable,
            tactics=[m.to_dict() for m in tactics_matched],
            learned=learned, seconds=time.time() - started, notes=notes)
        return result

    if status == INCOMPLETE and pipeline is None and errors:
        detail = errors[-1]
        error_actions = (NextAction("read the failure and fix the input, then re-run",
                                    f"the engine raised on every round: {detail}",
                                    "cheap", 1),
                         NextAction("run the pipeline directly for the full trace "
                                    "(blackheart pipeline --source PATH)",
                                    "the pursuit records one line per round; the "
                                    "pipeline prints the stage that failed",
                                    "cheap", 2))
        return PursuitResult(
            status=BLOCKED, target=str(source), rounds=rounds_done,
            residual=Residual(kind=ERROR, detail=detail, next_actions=error_actions),
            next_actions=error_actions,
            tactics=[m.to_dict() for m in tactics_matched], learned=learned,
            seconds=time.time() - started, notes=notes + [f"error: {detail}"])

    if status == INCOMPLETE and pipeline is None:
        # The budget closed before a single round ran: that is a gap with a fix,
        # not a statement about the target.
        budget_actions = (NextAction("raise --budget-seconds and re-run",
                                     "no round ran inside the wall-clock budget",
                                     "cheap", 1),
                          NextAction("lower --depth for the first round",
                                     "a shallower first round proves the path works "
                                     "before the bound rises", "cheap", 2))
        return PursuitResult(
            status=INCOMPLETE, target=str(source), rounds=rounds_done,
            residual=Residual(kind=BUDGET, detail="no round ran inside the budget",
                              next_actions=budget_actions),
            next_actions=budget_actions,
            tactics=[m.to_dict() for m in tactics_matched],
            learned=learned, seconds=time.time() - started, notes=notes)

    if status == INCOMPLETE and pipeline is not None and str(
            pipeline.status).upper() in ("UNMODELLED", "BLOCKED", "ERROR",
                                         "NO_COMPILER", "UNSUPPORTED"):
        # The engine could not build a model to search: BLOCKED, with the
        # pipeline's own reason and the action that would unblock it.
        detail = "; ".join(pipeline.reasons[:3]) or pipeline.status
        blocked_actions = (NextAction("point --source at the contract, not the tree root",
                                      "the model is derived per contract or per "
                                      "composed tree", "cheap", 1),
                           NextAction("read the tree first (blackheart ingest PATH)",
                                      "the scanner names the language and the "
                                      "constructs the model cannot execute", "cheap", 2))
        return PursuitResult(
            status=BLOCKED, target=str(source), rounds=rounds_done,
            residual=Residual(kind=NOT_DERIVABLE, detail=detail,
                              next_actions=blocked_actions),
            next_actions=blocked_actions,
            tactics=[m.to_dict() for m in tactics_matched],
            learned=learned, pipeline_status=pipeline.status,
            seconds=time.time() - started, notes=notes)

    if status == INCOMPLETE:
        assert pipeline is not None
        residual = _residual_from(pipeline, notes)
        actions = list(residual.next_actions)
        if tactics_matched and not any(a.rank <= 1 for a in actions):
            actions.insert(0, NextAction(
                action="probe the matched tactics (blackheart tactics match --source PATH)",
                why=f"{len(tactics_matched)} learned tactic(s) apply and none produced "
                    "a witness yet",
                cost="moderate", rank=1))
        if not tactics_matched:
            actions.append(NextAction(
                action="learn more tactics (blackheart tactics ingest)",
                why="the corpus does not describe this target's shape; a new public "
                    "write-up may",
                cost="cheap", rank=5))
        result = PursuitResult(
            status=INCOMPLETE, target=str(source), rounds=rounds_done, residual=residual,
            next_actions=tuple(sorted(actions, key=lambda a: a.rank)),
            tactics=[m.to_dict() for m in tactics_matched], learned=learned,
            pipeline_status=pipeline.status, finding_status=pipeline.finding_status,
            seconds=time.time() - started, notes=notes)
        return result

    result = PursuitResult(
        status=status, target=str(source), rounds=rounds_done,
        tactics=[m.to_dict() for m in tactics_matched], learned=learned,
        pipeline_status=pipeline.status if pipeline else "",
        finding_status=pipeline.finding_status if pipeline else "",
        seconds=time.time() - started, notes=notes)
    return result
