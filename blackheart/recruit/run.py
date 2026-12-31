"""Recruit, then work: plan one program, materialize its scope, run the mission.

The run is deliberately thin. It composes four tested pieces and adds no engine:

1. :func:`blackheart.recruit.assess.verify_policy` reads the program's own
   documents and decides whether it may be worked on;
2. :func:`blackheart.program_intel.preflight.preflight` builds the known-issue
   corpus from those same documents -- a mission does not start before the
   program's own issues are excluded;
3. :func:`blackheart.recruit.materialize.clone_read_only` puts the in-scope
   repository on disk, pinned and digested;
4. :func:`blackheart.mission.run_mission` runs the source pipeline and the bounty
   gate.

A source-only run has no bound deployment, so its ceiling is ``POTENTIALLY
PAYABLE``; the artifacts say so rather than implying more.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from ..models import utcnow
from ..jsonio import dumps as _json_dumps
from .assess import RecruitDecision, assess, verify_policy
from .materialize import MaterializedSource, clone_read_only

__all__ = ["RecruitResult", "recruit_plan", "recruit_run", "render_recruit"]


@dataclass
class RecruitResult:
    decision: RecruitDecision
    status: str = ""
    source: Optional[MaterializedSource] = None
    corpus: dict = field(default_factory=dict)
    mission: dict = field(default_factory=dict)
    contract_choice: dict = field(default_factory=dict)
    artifacts: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    started_at: str = field(default_factory=utcnow)

    @property
    def worked(self) -> bool:
        return bool(self.mission)

    def to_dict(self) -> dict[str, Any]:
        return {
            "slug": self.decision.slug,
            "status": self.status or self.decision.status,
            "worked": self.worked,
            "started_at": self.started_at,
            "decision": self.decision.to_dict(),
            "source": self.source.to_dict() if self.source else None,
            "corpus": dict(self.corpus),
            "contract_choice": dict(self.contract_choice),
            "mission": dict(self.mission),
            "artifacts": dict(self.artifacts),
            "notes": list(self.notes),
            "honesty": (
                "the run reads a public repository; it does not test a live target, "
                "submit anything or move funds, and a source-only result is never "
                "PAYABLE"
            ),
        }


def recruit_plan(candidate: Any, *, read: Optional[Callable[..., Any]] = None,
                 timeout: float = 25.0) -> RecruitDecision:
    """Assess one candidate from its own documents."""
    facts = verify_policy(candidate, read=read, timeout=timeout)
    return assess(candidate, facts)


#: State that holds value: a balance, a supply, a debt, an asset, a claim.
_VALUE_STATE_RE = re.compile(
    r"(balance|supply|asset|debt|share|amount|reserve|liquidity|collateral|"
    r"borrow|deposit|loan|fund|credit|claim|owed|total|value)", re.IGNORECASE)
#: An operation that moves it.
_VALUE_OP_RE = re.compile(
    r"(transfer|mint|burn|deposit|withdraw|borrow|repay|stake|unstake|"
    r"liquidat|swap|claim|redeem|send|payout|collect|sweep|rescue)",
    re.IGNORECASE)


def _value_moving(surface) -> int:
    """How much value the surface holds and moves, from its own declarations.

    State that holds value counts once per declaration; an externally-callable
    operation that moves it counts more. A fully modelled maths or base contract
    scores 0, so model fit alone cannot put it ahead of the money-moving
    contract. It is a heuristic over the recovered surface, not a claim.
    """
    score = 2 * sum(1 for name in getattr(surface, "state_vars", ())
                    if _VALUE_STATE_RE.search(name or ""))
    for fn in getattr(surface, "functions", ()):
        if not getattr(fn, "externally_callable", False):
            continue
        body = getattr(fn, "body", "") or ""
        name = getattr(fn, "name", "") or ""
        if "payable" in (getattr(fn, "mutability", "") or "") or "payable" in body:
            score += 4
        if _VALUE_OP_RE.search(name) or _VALUE_OP_RE.search(body):
            score += 2
    return score


def choose_contract(root: str | Path, *, limit: int = 0) -> dict:
    """Rank the pipeline's own top contracts by how much the model can represent.

    Three signals, in this order. **The deployment configuration comes first**:
    `ingest/deployment_config.py` reads the tree's own broadcast record, Foundry
    script, ignition module or `deployments/` directory, and a contract the
    configuration deploys outranks one it does not. **Value movement comes
    next**: the pipeline's sweep order already ranks a contract by how likely an
    unprivileged caller can move value in it, and that ranking keeps a protocol's
    bridge or vault ahead of a base class it inherits. **Model fit comes last**:
    among the contracts the sweep would screen, the one with the highest modelled
    share is where a witness can actually be certified.

    Each signal alone has already chosen wrong: fit alone picked
    `ERC20BurnableUpgradeable` (a fully modelled OpenZeppelin base) over the
    bridge that was the target, size alone picked a contract whose `initialize`
    is assembly-heavy and left the model at 6 of 20 operations, and neither can
    tell a deployment from a library. The artifact records the ranking and the
    configuration's evidence, so ``--contract`` stays the operator's.
    """
    from ..control import load_source_tree
    from ..ingest.solidity import scan_source
    from ..ingest.synthesize import synthesize
    from ..ingest.deployment_config import selection_hint
    from ..pipeline import _SWEEP_CAP, _has_entry_point, _sweep_order

    surfaces: list = []
    for path, text in load_source_tree(root).items():
        surfaces.extend(scan_source(text, path))
    registry: dict = {}
    for surface in surfaces:
        registry.setdefault(surface.name, surface)
    from ..pipeline import _is_vendored_path

    ordered = [s for s in _sweep_order(surfaces)
               if getattr(s, "kind", "") != "interface" and _has_entry_point(s)
               and not _is_vendored_path(getattr(s, "path", ""))]
    rows: list[dict] = []
    for priority, surface in enumerate(ordered[:_SWEEP_CAP]):
        try:
            _target, report = synthesize(surface, registry=registry)
        except Exception:  # noqa: BLE001 - an unsynthesizable contract is a skip
            continue
        modelled = len(report.modelled_ops)
        total = modelled + len(report.unmodelled_ops)
        rows.append({"contract": surface.name, "priority": priority,
                     "modelled": modelled,
                     "unmodelled": len(report.unmodelled_ops),
                     "share": round(modelled / total, 3) if total else 0.0,
                     "value_moving": _value_moving(surface),
                     "path": getattr(surface, "path", "")})
    # The tree's own deployment configuration outranks both signals: it is the
    # only thing in the tree that says which contract the program deployed, and
    # a fully modelled base class is still not the target.
    hint = selection_hint(root, [row["contract"] for row in rows])
    deployed = set(hint["deployed"])
    for row in rows:
        row["deployed"] = row["contract"] in deployed
    # The deployment configuration, then the value-moving surface, then the
    # sweep order, then model fit. Fit is last on purpose: a fully modelled base
    # class is not the target.
    rows.sort(key=lambda r: (not r["deployed"], -r["value_moving"],
                             r["priority"], -r["share"]))
    return {"total": len(ordered), "rows": rows[:limit] if limit else rows,
            "deployment": hint}


def _authorize_from_policy(config: Any, decision: Any) -> None:
    """Establish scope and the authorization gate from the program's own policy.

    Recruit verified the policy and ``assess`` decided the program permits the
    work, so the two facts the pipeline needs before it may call a finding
    confirmed are established here -- from the document, not from an operator
    declaration. A decision that is not ready authorises nothing: the caller
    never reaches this point, and the guard keeps that true if it ever does.
    """
    if not getattr(decision, "ready", False):
        return
    policy = getattr(decision, "policy", {}) or {}
    config.in_scope = True
    config.authorization_gate_passed = True
    config.scope_reference = str(policy.get("url", "") or "")


def recruit_run(candidate: Any, *, out_dir: str | Path, contract: str = "",
                severity: str = "", allow_unscanned: tuple[str, ...] = (),
                protocol: bool = False,
                time_budget: float = 900.0,
                read: Optional[Callable[..., Any]] = None,
                timeout: float = 25.0,
                clone: Optional[Callable[..., MaterializedSource]] = None,
                preflight_fn: Optional[Callable[..., Any]] = None,
                mission_fn: Optional[Callable[..., Any]] = None,
                vendor_fn: Optional[Callable[..., Any]] = None) -> RecruitResult:
    """Plan, materialize and run one program, writing every artifact it produced."""
    from ..mission import program_from_policy_source
    from ..pipeline import PipelineConfig

    out = Path(out_dir)
    facts = verify_policy(candidate, read=read, timeout=timeout)
    decision = assess(candidate, facts)
    result = RecruitResult(decision=decision, status=decision.status)
    if not decision.ready:
        result.notes.append(
            "no work started: the decision is " + decision.status)
        _write(out, result)
        return result

    out.mkdir(parents=True, exist_ok=True)
    policy_file = out / "policy.txt"
    policy_file.write_text(facts.text, encoding="utf-8")

    # 1. The program's own known issues, before any analysis.
    if preflight_fn is None:
        from ..program_intel.preflight import preflight

        report = preflight(candidate.slug, list(candidate.documents),
                           root=str(out / "corpus"), timeout=timeout)
    else:
        report = preflight_fn(candidate.slug, list(candidate.documents),
                              root=str(out / "corpus"), timeout=timeout)
    result.corpus = {
        "state": report.state, "ready": report.ready,
        "path": report.corpus_path,
        "documents": [d.to_dict() for d in report.documents],
        "issues": len(report.issues),
        "gaps": list(report.gaps),
    }
    if not report.ready:
        result.status = "BLOCKED_CORPUS"
        result.notes.append(
            "no mission started: the program's known issues could not be "
            f"established ({report.state})")
        _write(out, result)
        return result

    # 2. The in-scope repository, read-only and pinned.
    cloner = clone or clone_read_only
    source = cloner(candidate.repos[0], out / "src" / candidate.slug, timeout=600)
    result.source = source
    if not source.ok:
        result.status = "BLOCKED_SOURCE"
        result.notes.append(f"the scope repository could not be read: {source.error}")
        _write(out, result)
        return result

    # 2b. The program's declared Solidity dependencies, read from the public npm
    #     registry. A repository rarely carries the libraries it imports, and an
    #     unresolved base class or constant leaves the contract unmodellable.
    #     A dependency is a declaration source: the sweep still screens only the
    #     program's own contracts.
    vendor = vendor_fn
    if vendor is None:
        from ..ingest.deps import vendor_solidity_dependencies

        vendor = vendor_solidity_dependencies
    try:
        dependencies = vendor(source.root)
    except Exception as exc:  # noqa: BLE001 - vendoring aids the model, never gates it
        dependencies = None
        result.notes.append(f"dependency vendoring failed: {exc}")
    if dependencies is not None:
        result.artifacts["dependencies"] = dependencies.to_dict()
        if dependencies.solidity_files:
            result.notes.append(
                f"vendored {len(dependencies.names)} declared dependency package(s): "
                f"{dependencies.solidity_files} Solidity file(s) under "
                f"{dependencies.dest}")
        for gap in dependencies.gaps:
            result.notes.append(f"dependency gap: {gap}")

    # 3. Pick the contract the model can represent, when the tree is too large
    #    for the pipeline's own sweep (which then picks by size, not by fit).
    ranking: list[dict] = []
    if not contract:
        try:
            ranking = choose_contract(source.root)["rows"]
        except Exception:  # noqa: BLE001 - ranking is information, not a gate
            ranking = []
        if ranking and ranking[0]["share"] >= 0.6:
            result.notes.append(
                f"{ranking[0]['contract']} is the best-modelled candidate "
                f"(share {ranking[0]['share']}); select it with --contract to "
                "spend the run there")
        elif ranking:
            result.notes.append(
                "no candidate in the pipeline's sweep reaches a modelled share of "
                f"0.6 (best {ranking[0]['contract']} at {ranking[0]['share']}); the "
                "model cannot certify this tree yet, and the run will report the "
                "coverage gap rather than a clean result")
    result.contract_choice = {"chosen": contract, "candidates": ranking}

    # 4. The existing mission, under the program's own policy.
    program = program_from_policy_source(str(policy_file), program=candidate.slug,
                                         severity=severity)
    program.update({"component": "", "reward_available": None,
                    "policy_url": decision.policy.get("url", ""),
                    "retrieved_at": decision.policy.get("retrieved_at", ""),
                    "policy_revision": "sha256:"
                    + str(decision.policy.get("sha256", ""))[:16]})
    config = PipelineConfig(
        source_path=source.root, contract_name=contract, severity=severity,
        allow_unscanned=tuple(allow_unscanned), protocol=protocol,
        # An unattended run must terminate: a composed protocol's alphabet makes
        # an unbounded search minutes long, and the run then reports INCOMPLETE
        # with the budget it spent instead of hanging. 0 keeps it unbounded.
        time_budget=time_budget,
        findings_root=str(out / "findings"), evidence_root=str(out / "evidence"))
    # The program's own policy authorises the run (see _authorize_from_policy):
    # without this the pipeline can never reach CONFIRMED on a recruited target,
    # and the operator would have to declare scope by hand for every program.
    _authorize_from_policy(config, decision)
    if mission_fn is None:
        from ..mission import run_mission

        artifacts = run_mission(config, directory=str(out / "mission"),
                                program=program, corpus=report.corpus,
                                severity=severity)
    else:
        artifacts = mission_fn(config, directory=str(out / "mission"),
                               program=program, corpus=report.corpus,
                               severity=severity)
    result.mission = {
        "status": artifacts.result.status,
        "verdict": artifacts.result.verdict_line(),
        "finding_id": artifacts.result.finding_id,
        "finding_status": artifacts.result.finding_status,
        "confirmed": artifacts.result.confirmed,
        "invariant_id": artifacts.result.invariant_id,
        "mission_json": str(artifacts.json_path),
        "report": str(artifacts.markdown_path),
    }
    if artifacts.payable is not None:
        result.mission["determination"] = artifacts.payable.determination
        result.mission["disposition"] = artifacts.payable.disposition
        result.mission["blockers"] = list(artifacts.payable.blockers)
    result.status = artifacts.result.status
    result.artifacts = {
        "policy": str(policy_file),
        "source": source.root,
        "mission": str(artifacts.json_path),
        "report": str(artifacts.markdown_path),
    }
    if result.mission.get("determination") in ("PAYABLE",):
        result.notes.append(
            "a source-only run cannot be PAYABLE; check the determination's "
            "deployment evidence")
    _write(out, result)
    return result


def _write(out: Path, result: RecruitResult) -> None:
    out.mkdir(parents=True, exist_ok=True)
    payload = result.to_dict()
    (out / "recruit.json").write_text(_json_dumps(payload, indent=2), encoding="utf-8")
    (out / "RECRUIT.md").write_text(render_recruit(result), encoding="utf-8")
    result.artifacts.setdefault("recruit_json", str(out / "recruit.json"))
    result.artifacts.setdefault("recruit_report", str(out / "RECRUIT.md"))


def render_recruit(result: RecruitResult) -> str:
    decision = result.decision
    lines = [
        f"# Recruit: {decision.slug}",
        "",
        f"- Status: `{result.status or decision.status}`",
        f"- Permission: `{decision.permission}`",
        f"- Active testing permitted: `{decision.active_testing_permitted}`",
    ]
    policy = decision.policy or {}
    if policy.get("url"):
        lines.append(f"- Policy: {policy['url']} (sha256 "
                     f"`{str(policy.get('sha256', ''))[:16]}`)")
    lines += ["", "## Decision", ""]
    lines += [f"- {reason}" for reason in decision.reasons] or ["- (no reasons)"]
    if result.source is not None:
        lines += ["", "## Source", "",
                  f"- Repository: `{result.source.repo}`",
                  f"- Commit: `{result.source.commit}`",
                  f"- Digest: `{result.source.digest}` ({result.source.files} files)"]
    if result.corpus:
        lines += ["", "## Known-issue corpus", "",
                  f"- State: `{result.corpus.get('state')}`",
                  f"- Issues: {result.corpus.get('issues')}"]
        lines += [f"- gap: {gap}" for gap in result.corpus.get("gaps", [])[:5]]
    if result.mission:
        lines += ["", "## Mission", "",
                  f"- Status: `{result.mission.get('status')}`",
                  f"- Finding: `{result.mission.get('finding_id')}` "
                  f"(`{result.mission.get('finding_status')}`)",
                  f"- Determination: `{result.mission.get('determination', 'none')}` "
                  f"(`{result.mission.get('disposition', '')}`)"]
        lines += [f"- blocker: {b}" for b in result.mission.get("blockers", [])]
    if result.notes:
        lines += ["", "## Notes", ""]
        lines += [f"- {note}" for note in result.notes]
    lines += ["", "> Recruiting a program authorizes reading its published source, "
                  "nothing else. No live target is tested and nothing is submitted."]
    return "\n".join(lines) + "\n"
