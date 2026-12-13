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
from pathlib import Path
from typing import Optional, Protocol, cast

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
#: Nothing outstanding: only a bounty determination may say this.
NONE = "NONE"
#: The work is sound but the program's rules decide against it.
ELIGIBILITY = "ELIGIBILITY"
#: The evidence the decision needs has not been gathered.
EVIDENCE = "EVIDENCE"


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
    #: The corpus this run consulted (path, usable count, supported edges).
    corpus: dict = field(default_factory=dict)
    #: Learned mechanisms that speak like the target but have no model.
    unmodelled_mechanisms: list[dict] = field(default_factory=list)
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
            "corpus": self.corpus,
            "unmodelled_mechanisms": self.unmodelled_mechanisms,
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


#: What a bare status word means in residual terms, for callers that report a
#: status and a next action but no coverage/verification dictionaries. The bounty
#: determinations are here too, so a mission or driver is read the same way.
_RESIDUAL_BY_STATUS = {
    "REPRODUCED": NO_DEPLOYMENT, "VERIFIED": NO_DEPLOYMENT,
    "CONFIRMED": NO_DEPLOYMENT, "FOUND": NO_DEPLOYMENT,
    "INCOMPLETE": NO_WITNESS, "NO_VIOLATION": NO_WITNESS, "NOT_FOUND": NO_WITNESS,
    "LEADS_ONLY": NO_WITNESS, "UNVERIFIED": NO_CONTROL,
    "BLOCKED": MODEL_GAP, "UNMODELLED": NOT_DERIVABLE, "ERROR": ERROR,
    "REFUSED": MODEL_GAP,
    # A payable determination is the one state with nothing outstanding. It is
    # reachable only from the bounty gate's own answer, never from a search.
    "PAYABLE": NONE,
    "POTENTIALLY PAYABLE": NO_DEPLOYMENT,
    "NOT PAYABLE": ELIGIBILITY, "C_VALID_NOT_PAYABLE": ELIGIBILITY,
    "UNRESOLVED": EVIDENCE, "F_NOT_ASSESSED": EVIDENCE, "F_NO_ASSESSED": EVIDENCE,
    "NO_DECISION": EVIDENCE,
}


def residual_for_status(status: str, action: object = None, *,
                        notes: Optional[list[str]] = None) -> Residual:
    """A residual from a status word and one already-planned action.

    ``drive``, ``mission`` and ``autonomy`` each name a next action; this reads it
    into the shared residual so every stopped run is legible the same way, and a
    status nobody has classified is a gap rather than a clean result.
    """
    word = str(status or "").upper()
    kind = _RESIDUAL_BY_STATUS.get(word)
    detail = ""
    actions: list[NextAction] = []
    if action is not None:
        if hasattr(action, "reason"):
            detail = str(getattr(action, "reason", ""))[:200]
            actions.append(NextAction(
                action=str(getattr(action, "id", "")) or "the planned action",
                why=f"{getattr(action, 'engine', '')}: {detail}".strip(": "),
                cost="cheap", rank=1))
        elif isinstance(action, str):
            detail = action[:200]
            actions.append(NextAction(action=action, why="named by the run",
                                      cost="cheap", rank=1))
    if kind is None:
        kind = MODEL_GAP
        detail = detail or f"unclassified status {status!r}: read it as a gap"
    return Residual(kind=kind, detail=detail, next_actions=tuple(actions))


def _progress(pipeline: object) -> tuple[int, int]:
    """A cheap signature of what a round could see, for geometric escalation."""
    coverage = getattr(pipeline, "model_coverage", {}) or {}
    items = coverage.get("items") or []
    modelled = sum(1 for item in items
                   if str(item.get("status", "")).upper() == "MODELLED")
    certificate = getattr(pipeline, "certificate", {}) or {}
    return modelled, int(certificate.get("sequences") or certificate.get("count") or 0)


_SOURCE_SUFFIXES = (".sol", ".vy", ".rs", ".go", ".js", ".ts", ".py")


def _tree_text(path: str, *, max_files: int = 200, max_bytes: int = 2_000_000) -> str:
    """The target's source text, for matching a corpus against it.

    Bounded on both axes: a large tree is read until the cap, and a cap that is
    hit is a declared limit rather than a silent truncation of the match.
    """
    root = Path(path)
    files = [root] if root.is_file() else sorted(
        p for p in root.rglob("*") if p.is_file() and p.suffix in _SOURCE_SUFFIXES)
    chunks: list[str] = []
    total = 0
    for file in files[:max_files]:
        try:
            text = file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        chunks.append(text)
        total += len(text)
        if total >= max_bytes:
            break
    return "\n".join(chunks)


class RoundView(Protocol):
    """What ``pursue`` reads from one round, whichever engine produced it."""

    status: str
    invariant_id: str
    reasons: list[str]
    confirmed: bool
    model_coverage: dict
    certificate: dict
    poc_control: dict
    belief: dict
    verification: dict
    deployment: dict
    finding_status: str


@dataclass
class DerivedRound:
    """A round that certified a derived model, shaped like a pipeline result.

    ``pursue`` reads a round through the pipeline's own attribute names, so a
    non-Solidity target is worked by the same loop instead of being refused. The
    fields carry the certifier's verdict verbatim; nothing is upgraded here.
    """

    status: str
    target: str = ""
    invariant_id: str = ""
    reasons: list[str] = field(default_factory=list)
    confirmed: bool = False
    model_coverage: dict = field(default_factory=dict)
    certificate: dict = field(default_factory=dict)
    poc_control: dict = field(default_factory=dict)
    belief: dict = field(default_factory=dict)
    verification: dict = field(default_factory=dict)
    deployment: dict = field(default_factory=dict)
    finding_status: str = ""


def derived_round(source: str, *, contract: str = "", control_source: str = "",
                  control_contract: str = "", depth: int = 2,
                  max_sequences: int = 200_000,
                  invariant_filter: tuple[str, ...] = ()) -> DerivedRound:
    """Certify a tree whose model is not a ``ContractSurface``.

    The same ``derive_model_target`` and bounded-exhaustive certifier ``hunt`` and
    ``drive`` use, so a JS/TS, Python, Substrate or Anchor target is worked by the
    pursuit instead of being refused. A vulnerable witness with a clean control is
    ``REPRODUCED``; a control that also breaks is ``CONTROL_ALSO_VULNERABLE``; an
    unexhaustive clean search is ``INCOMPLETE``, never ``NO_VIOLATION``.
    """
    from .assurance.certify import CertifyConfig, certify
    from .ingest.source_model import derive_model_target

    derived = derive_model_target(source, contract=contract)
    config = CertifyConfig(max_depth=depth, max_sequences=max_sequences,
                           invariant_filter=invariant_filter)
    certificate = certify(derived.target, config)
    coverage = dict(certificate.model_coverage or {})
    reasons: list[str] = []
    invariant_id = ""
    if certificate.violations:
        invariant_id = str(certificate.violations[0].get("invariant_id", ""))
    control: dict = {}
    status = "INCOMPLETE"
    if certificate.violations:
        reasons.append(f"{len(certificate.violations)} witness(es) at depth {depth} "
                       f"on {derived.name}")
        if control_source:
            twin = derive_model_target(control_source, contract=control_contract or contract)
            twin_cert = certify(twin.target, config)
            control = {"name": twin.name, "violations": len(twin_cert.violations),
                       "status": ("CONTROL_ALSO_VULNERABLE" if twin_cert.violations
                                  else "CONTROL_CLEAN")}
            status = ("CONTROL_ALSO_VULNERABLE" if twin_cert.violations
                      else "REPRODUCED")
            if twin_cert.violations:
                reasons.append(f"the control {twin.name} breaks the same invariant, so "
                               "the witness does not distinguish the target")
        else:
            status = "REPRODUCED"
    else:
        reasons.append(certificate.truncated_reason
                       or f"no counterexample within depth {depth}")
        if certificate.exhaustive and not certificate.unevaluable:
            status = "NO_VIOLATION"
    return DerivedRound(
        status=status, target=derived.name, invariant_id=invariant_id,
        reasons=reasons, model_coverage=coverage,
        certificate=certificate.to_dict(), poc_control=control)


def _work_round(config: object, source: str, contract: str, control_source: str,
                control_contract: str, depth: int) -> RoundView:
    """The pipeline when the tree has a Solidity model, the derived certifier else.

    A JS/TS, Python, Substrate or Anchor tree has no ``ContractSurface``, so the
    source pipeline refuses it. That refusal is a routing fact, not a verdict, and
    the pursuit works the target with the model the scanner did derive.
    """
    from .ingest.source_model import ModelNotDerivable
    from .pipeline import run_source_pipeline

    try:
        result: Optional[RoundView] = cast(
            RoundView, run_source_pipeline(config))  # type: ignore[arg-type]
    except ModelNotDerivable:
        result = None
    if result is not None and not _no_surface(result):
        return result
    try:
        return derived_round(source, contract=contract, control_source=control_source,
                             control_contract=control_contract, depth=depth)
    except ModelNotDerivable:
        if result is None:
            raise
        return result


def _no_surface(result: object) -> bool:
    """True when the pipeline refused because this language has no surface model.

    That is a routing fact -- the tree is JS/TS, Python, Substrate or Anchor -- not a
    verdict about the target, so the pursuit works it with the derived model.
    """
    if str(getattr(result, "status", "")).upper() != "BLOCKED":
        return False
    text = " ".join(str(r) for r in getattr(result, "reasons", []) or []).lower()
    return ("language coverage" in text or "not derivable" in text
            or "not_derivable" in text or "no scanner exists" in text)


def pursue(source: str, *, contract: str = "", control_source: str = "",
           control_contract: str = "", rounds: int = 3, depth: int = 2,
           budget_seconds: float = 300.0, corpus: Optional[TacticCorpus] = None,
           learn: bool = False, cache_dir: str = "", offline: bool = False,
           poc: bool = False, protocol: bool = False,
           time_budget: float = 120.0, in_scope: bool = False,
           scope_reference: str = "", authorized_by: str = "",
           require_independent_engine: bool = False) -> PursuitResult:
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
        store.observe(report.observations)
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
    # A mechanism the corpus knows about but cannot execute, whose words appear in
    # the target, is a coverage warning the operator must see.
    unmodelled: list[dict] = []
    try:
        from .tactics.compose import unmodelled_mechanisms

        unmodelled = list(unmodelled_mechanisms(store, _tree_text(source)))
        if unmodelled:
            notes.append(f"{len(unmodelled)} unmodelled mechanism(s) speak like this "
                         "target: the search cannot look for them")
    except OSError:
        pass

    from .ingest.source_model import ModelNotDerivable, source_authority
    from .pipeline import PipelineConfig

    corpus_info = {"path": str(store.path), "usable": len(store.usable()),
                   "edges_supported": len(store.observed_edges()),
                   "composed": len(composed), "learned": bool(learn)}
    result: PursuitResult
    rounds_done: list[Round] = []
    errors: list[str] = []
    pipeline: Optional[RoundView] = None
    depth_step = 0
    last_progress: Optional[tuple[int, int]] = None
    status = INCOMPLETE
    try:
        with source_authority():
            for index in range(1, max(1, rounds) + 1):
                attempt_depth = min(depth + depth_step, depth + rounds)
                depth_step = max(depth_step, index - 1)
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
                    # Scope is the operator's declaration. Without it the run
                    # stays a certified lead and can never be CONFIRMED.
                    in_scope=(True if in_scope else None),
                    authorization_gate_passed=(True if authorized_by else None),
                    scope_reference=(scope_reference or authorized_by),
                    require_independent_engine=require_independent_engine,
                )
                round_started = time.time()
                try:
                    pipeline = _work_round(config, source, contract, control_source,
                                           control_contract, attempt_depth)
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
                # Geometric escalation: a round that could see nothing more than
                # the last one buys nothing, so the next bound jumps instead of
                # stepping. Depth stays inside the caller's cap.
                progress = _progress(pipeline)
                if progress == last_progress:
                    depth_step *= 2
                    notes.append(f"round {index} added no reachable state; jumping to "
                                 f"depth {min(depth + depth_step, depth + rounds)}")
                last_progress = progress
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
            corpus=corpus_info, unmodelled_mechanisms=unmodelled,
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
            corpus=corpus_info, unmodelled_mechanisms=unmodelled,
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
            corpus=corpus_info, unmodelled_mechanisms=unmodelled,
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
            pipeline_status=pipeline.status,
            finding_status=getattr(pipeline, "finding_status", ""),
            seconds=time.time() - started, notes=notes)
        return result

    result = PursuitResult(
        status=status, target=str(source), rounds=rounds_done,
        tactics=[m.to_dict() for m in tactics_matched],
        corpus=corpus_info, unmodelled_mechanisms=unmodelled, learned=learned,
        pipeline_status=pipeline.status if pipeline else "",
        finding_status=getattr(pipeline, "finding_status", "") if pipeline else "",
        seconds=time.time() - started, notes=notes)
    return result
