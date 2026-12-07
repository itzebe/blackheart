"""One resumable mission artifact around the source pipeline.

The engines are individually callable, but an operator should not have to
reconstruct which stage ran, what it concluded, and where the evidence lives.
This module runs the existing source pipeline and writes two artifacts:

* ``mission.json`` -- the complete :class:`PipelineResult` payload;
* ``MISSION.md`` -- a short human report with every stage's own status.

It adds no engine and upgrades nothing: a lead stays a lead, a bounded negative
stays a bounded negative, and only the pipeline's own verdict is printed.

With an official policy supplied (``program=``), the same run is carried one
step further: the certified witness becomes a :class:`CandidateRecord`, the
live duplicate check and the program's known-issue corpus are applied, and the
bounty gate decides. The mission then stops at that determination -- it does not
render a submission package and it never upgrades a lead to a finding.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .pipeline import PipelineConfig, PipelineResult, run_source_pipeline


@dataclass
class PayableAssessment:
    """The gate's determination for one mission witness, with its evidence."""

    determination: str
    disposition: str
    reasons: list[str] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    duplicate_check: str = ""
    known_issues: Optional[dict] = None
    dedupe: Optional[dict] = None

    @property
    def stops_here(self) -> bool:
        """True when the gate reached PAYABLE or POTENTIALLY PAYABLE."""
        return self.determination in ("PAYABLE", "POTENTIALLY PAYABLE")

    def to_dict(self) -> dict:
        return {
            "determination": self.determination,
            "disposition": self.disposition,
            "reasons": list(self.reasons),
            "blockers": list(self.blockers),
            "duplicate_check": self.duplicate_check,
            "known_issues": dict(self.known_issues or {}) or None,
            "dedupe": dict(self.dedupe or {}) or None,
        }


@dataclass
class MissionArtifacts:
    result: PipelineResult
    directory: Path
    json_path: Path
    markdown_path: Path
    payable: Optional[PayableAssessment] = None

    def to_dict(self) -> dict:
        payload = {
            "result": self.result.to_dict(),
            "artifacts": {
                "directory": str(self.directory),
                "json": str(self.json_path),
                "markdown": str(self.markdown_path),
            },
        }
        if self.payable is not None:
            payload["payable"] = self.payable.to_dict()
        return payload


def _slug(text: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", text.strip()).strip(".-")
    return cleaned or "mission"


def render_markdown(result: PipelineResult,
                    payable: Optional[PayableAssessment] = None) -> str:
    lines = [
        f"# Mission: {result.target or result.address}",
        "",
        f"- Status: `{result.status}`",
        f"- Confirmed: `{result.confirmed}`",
        f"- Verdict: {result.verdict_line()}",
        f"- Invariant: `{result.invariant_id or 'none'}`",
        f"- Finding: `{result.finding_id or 'none'}` "
        f"(`{result.finding_status or 'none'}`)",
        "",
        "## Stages",
        "",
    ]
    for stage in result.stages:
        lines.append(f"- `{stage.stage}` — **{stage.status}** — {stage.summary}")
    if payable is not None:
        lines += ["", "## Bounty determination", "",
                  f"- Determination: **{payable.determination}**",
                  f"- Disposition: `{payable.disposition}`",
                  f"- Duplicate check: {payable.duplicate_check or '(none recorded)'}"]
        for reason in payable.reasons:
            lines.append(f"- reason: {reason}")
        for blocker in payable.blockers:
            lines.append(f"- blocker: {blocker}")
        if payable.known_issues:
            lines.append(f"- known issues: `{payable.known_issues.get('verdict', '')}`")
        if payable.dedupe:
            lines.append(f"- dedupe: `{payable.dedupe.get('status', '')}` "
                         f"(searched={payable.dedupe.get('searched')})")
        lines += ["", "> The mission stops at the determination. It does not render a "
                      "submission package."]
    if result.reasons:
        lines += ["", "## Reasons and limits", ""]
        lines += [f"- {reason}" for reason in result.reasons]
    if result.economic:
        lines += ["", "## Economic result", "", "```json",
                  json.dumps(result.economic, indent=2), "```"]
    if result.verification:
        lines += ["", "## Independent verification", "", "```json",
                  json.dumps(result.verification, indent=2), "```"]
    lines += ["", "> A local source model is not a deployment claim. A lead is not a finding."]
    return "\n".join(lines) + "\n"


def _target_names(result: PipelineResult, config: PipelineConfig) -> set[str]:
    names = {str(result.target or ""), str(config.contract_name or "")}
    if config.source_path:
        names.add(Path(config.source_path).stem)
    return {n for n in names if n}


def _reproduction_status(result: PipelineResult) -> str:
    """Map the pipeline's own outcome onto the gate's reproduction vocabulary."""
    if result.confirmed:
        return "CONFIRMED"
    status = str((result.poc or {}).get("status") or "").strip().upper()
    return {
        "PASS": "POC_PASS", "FAIL": "POC_FAIL",
        "BLOCKED": "POC_BLOCKED", "INCOMPLETE": "POC_INCOMPLETE",
    }.get(status, "MODEL")


def _evidence_refs(result: PipelineResult, evidence_root: str) -> list[str]:
    """Store what the pipeline produced as evidence and return the ids."""
    if not evidence_root:
        return []
    from .evidence import EvidenceStore

    store = EvidenceStore(evidence_root)
    refs: list[str] = []
    for payload, kind, description in (
        (result.certificate, "certificate", "certifier certificate"),
        (result.poc, "poc-outcome", "pipeline PoC outcome"),
    ):
        if not payload:
            continue
        try:
            refs.append(store.put_json(payload, kind=kind, description=description).evidence_id)
        except OSError:
            continue
    solidity = str((result.poc or {}).get("solidity") or "")
    if solidity:
        try:
            refs.append(store.put_text(solidity, kind="poc-source",
                                       description="rendered Foundry PoC").evidence_id)
        except OSError:
            pass
    return refs


def assess_payability(result: PipelineResult, config: PipelineConfig, *,
                      program: dict, corpus: Any = None,
                      dedupe: bool = False, searcher: Any = None,
                      cache: Any = None, allow_fallback: bool = False,
                      assume_known: bool = False,
                      evidence_root: str = "") -> PayableAssessment:
    """Carry a certified witness through the official bounty gate.

    The record is built only from what the run actually produced: the witness
    status, the verification independence, a bound deployment truth when there is
    one, and the policy text the operator supplied. Anything the run did not
    establish stays empty and is treated as unverified downstream.
    """
    from .bounty import CandidateRecord
    from .bounty.gate import gate as run_gate
    from .bounty.known_gate import apply_known_issues
    from .ingest.truth import validate_deployment_truth
    from .program_intel.normalize import PolicyNormalizer

    text = str(program.get("policy_text") or program.get("text") or "")
    if not text:
        return PayableAssessment(
            determination="UNRESOLVED", disposition="F_NOT_ASSESSED",
            blockers=["no official policy text supplied: nothing can be gated"])

    policy = PolicyNormalizer().normalize(
        text,
        program=str(program.get("program") or ""),
        source_url=str(program.get("policy_url") or ""),
        version=str(program.get("policy_revision") or ""),
        retrieved_at=str(program.get("retrieved_at") or "") or None,
    )

    in_scope = list(policy.in_scope_assets())
    names = _target_names(result, config)
    if not in_scope:
        asset_scope = ""
    elif names & set(in_scope):
        asset_scope = "in_scope"
    else:
        asset_scope = "out_of_scope"

    deployment_verified: Optional[bool] = None
    deployment_truth: dict = {}
    if result.deployment:
        bound = bool(result.deployment.get("bound"))
        truth = dict(result.deployment.get("truth") or {})
        if bound and validate_deployment_truth(truth)[0]:
            deployment_verified, deployment_truth = True, truth
        elif result.deployment.get("bound") is False:
            deployment_verified = False

    record = CandidateRecord(
        candidate_id=str(result.finding_id or result.invariant_id
                         or config.contract_name or "candidate"),
        target=str(config.contract_name or result.target or ""),
        component=str(program.get("component") or ""),
        program=str(policy.program),
        policy_url=str(policy.source_url),
        policy_verified_at=str(policy.retrieved_at),
        policy_revision=str(policy.version),
        policy_sha256=str(policy.source_sha256),
        policy_text=str(policy.source_text),
        in_scope_assets=in_scope,
        out_of_scope_assets=list(policy.out_of_scope_assets()),
        exclusions=list(policy.known_issues) + list(policy.testing_restrictions),
        severity_criteria=dict(policy.severity_definitions),
        required_impact=str(policy.poc_standard),
        reward_conditions=str(policy.payouts),
        demonstrated_impact=str(result.invariant_id or result.status),
        attacker_prerequisites=["unprivileged caller"],
        reproduction_status=_reproduction_status(result),
        evidence_refs=_evidence_refs(result, evidence_root),
        review_independence=str((result.verification or {}).get("review_independence", "")),
        reviewer=str((result.verification or {}).get("reviewer", "")),
        root_cause=str(result.invariant_id or ""),
        affected_deployment=str(result.address or result.target or ""),
        deployment_verified=deployment_verified,
        deployment_truth=deployment_truth,
        asset_scope=asset_scope,
        component_status=str(program.get("component_status") or ""),
        vulnerability_class=str(result.invariant_id or ""),
        program_severity=str(program.get("severity") or ""),
        impact_meets_policy=program.get("impact_meets_policy"),
        known_or_fixed=None,
        duplicate_check=str(program.get("duplicate_check") or ""),
        reward_available=program.get("reward_available"),
        expected_payout=str(program.get("expected_payout") or ""),
        policy_sections=list(program.get("policy_sections") or []),
    )

    known_payload = None
    if corpus is not None:
        known_payload = apply_known_issues(record, corpus).to_dict()
    dedupe_payload = None
    if dedupe:
        from .bounty.dedupe import dedupe_candidate

        dedupe_payload = dedupe_candidate(
            record, searcher=searcher, cache=cache,
            allow_fallback=allow_fallback, assume_known=assume_known).to_dict()

    outcome = run_gate(record)
    return PayableAssessment(
        determination=outcome.determination,
        disposition=outcome.disposition,
        reasons=list(outcome.reasons),
        blockers=list(outcome.blockers),
        duplicate_check=record.duplicate_check,
        known_issues=known_payload,
        dedupe=dedupe_payload,
    )


def run_mission(config: PipelineConfig, *, directory: str | Path | None = None,
                program: Optional[dict] = None, corpus: Any = None,
                dedupe: bool = False, searcher: Any = None, cache: Any = None,
                allow_fallback: bool = False,
                assume_known: bool = False) -> MissionArtifacts:
    """Run the source pipeline, gate the witness when a policy is supplied."""
    result = run_source_pipeline(config)
    payable = None
    if program is not None:
        payable = assess_payability(
            result, config, program=program, corpus=corpus, dedupe=dedupe,
            searcher=searcher, cache=cache, allow_fallback=allow_fallback,
            assume_known=assume_known, evidence_root=config.evidence_root)
    root = Path(directory) if directory else (
        Path("research/private/missions") / _slug(
            config.contract_name or Path(config.source_path).stem or "mission"))
    root.mkdir(parents=True, exist_ok=True)
    json_path = root / "mission.json"
    markdown_path = root / "MISSION.md"
    payload = result.to_dict()
    if payable is not None:
        payload["payable"] = payable.to_dict()
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    markdown_path.write_text(render_markdown(result, payable), encoding="utf-8")
    return MissionArtifacts(result, root, json_path, markdown_path, payable)
