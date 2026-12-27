"""Run an authorized mission end to end, with no operator between phases.

A mission is the *series* layer over the tested modules: it takes an
authorization (program, authorizer, scope), a list of targets and a total
budget, runs the self-directed drive loop on each target, and returns one
honest verdict. It adds no search engine and upgrades no lead: ``FOUND``
means a witness the drive already certified, never a confirmed finding.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from .. import store_paths
from pathlib import Path
from typing import Any, Callable, Optional

from ..bounty.gate import CandidateRecord, gate
from ..bounty.known_gate import apply_known_issues
from ..drive import drive
from ..evidence import EvidenceStore
from ..ingest.truth import validate_deployment_truth
from ..program_intel.normalize import PolicyNormalizer
from ..toolchain.enforce import self_test_authority

_TERMINAL = ("FOUND", "NO_FINDING", "NO_SURFACE", "UNMODELLED", "ERROR", "BLOCKED")
_AUTHORIZATION_FIELDS = ("program", "authorized_by", "scope")


@dataclass
class TargetSpec:
    path: str
    contract: str = ""
    asset: str = ""

    @classmethod
    def from_dict(cls, data: dict) -> "TargetSpec":
        return cls(path=str(data.get("path") or ""),
                   contract=str(data.get("contract") or ""),
                   asset=str(data.get("asset") or ""))


def _coerce_known_issues(value: Any) -> Any:
    if isinstance(value, dict):
        from ..program_intel.known import KnownIssueCorpus

        return KnownIssueCorpus.from_dict(value)
    if isinstance(value, str) and value:
        from ..program_intel.known import KnownIssueCorpus

        return KnownIssueCorpus.load(value)
    return value


@dataclass
class MissionSpec:
    name: str
    authorization: dict = field(default_factory=dict)
    targets: list[TargetSpec] = field(default_factory=list)
    budget: int = 20
    #: Optional program policy. When present, its scope authorizes the targets
    #: and every FOUND witness is assessed against it by the bounty gate.
    program: dict = field(default_factory=dict)
    #: The program's own known-issue corpus. A path, an inline dict, or a
    #: ``KnownIssueCorpus``. It is required for a payable determination: with
    #: none, the gate records UNVERIFIED and stops at NOT_ASSESSED.
    known_issues: Any = None
    evidence_root: str = field(default_factory=store_paths.evidence_root)
    poc_runner: Any = None
    review: Any = None
    deployment: Any = None

    def __post_init__(self) -> None:
        self.known_issues = _coerce_known_issues(self.known_issues)

    @classmethod
    def from_dict(cls, data: dict) -> "MissionSpec":
        known = data.get("known_issues") or data.get("known_issue_corpus")
        if isinstance(known, dict):
            from ..program_intel.known import KnownIssueCorpus

            known = KnownIssueCorpus.from_dict(known)
        elif isinstance(known, str) and known:
            from ..program_intel.known import KnownIssueCorpus

            known = KnownIssueCorpus.load(known)
        name = str(data.get("name") or "mission")
        program = dict(data.get("program") or {})
        policy_url = str(data.get("policy_url") or "")
        if policy_url and not program:
            from ..mission import program_from_policy_source

            program = program_from_policy_source(
                policy_url,
                program=(str(data.get("program_name") or "") or name),
                severity=str(data.get("severity") or ""))
        return cls(
            name=name,
            authorization=dict(data.get("authorization") or {}),
            targets=[TargetSpec.from_dict(t) for t in (data.get("targets") or [])],
            budget=int(data.get("budget") or 20),
            program=program,
            known_issues=known,
            evidence_root=str(data.get("evidence_root") or "research/private/evidence"),
        )


@dataclass
class TargetResult:
    path: str
    status: str
    contracts: int = 0
    functions: int = 0
    findings: list[dict] = field(default_factory=list)
    next_action: dict = field(default_factory=dict)
    poc: dict = field(default_factory=dict)
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "status": self.status,
            "contracts": self.contracts,
            "functions": self.functions,
            "findings": list(self.findings),
            "next_action": dict(self.next_action),
            "poc": dict(self.poc),
            "reason": self.reason,
        }


@dataclass
class MissionReport:
    name: str
    authorized: bool = False
    authorization: dict = field(default_factory=dict)
    verdict: str = "REFUSED"
    targets: list[TargetResult] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    payable: list[dict] = field(default_factory=list)
    reason: str = ""
    trace: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "authorized": self.authorized,
            "authorization": dict(self.authorization),
            "verdict": self.verdict,
            "targets": [t.to_dict() for t in self.targets],
            "findings": list(self.findings),
            "payable": list(self.payable),
            "reason": self.reason,
            "trace": list(self.trace),
        }

    def render(self) -> str:
        lines = [f"mission: {self.name} -- {self.verdict}"]
        if not self.authorized:
            lines.append(f"  {self.reason}")
            return "\n".join(lines)
        for target in self.targets:
            lines.append(f"  {target.path}: {target.status} "
                         f"({target.contracts} contract(s), {len(target.findings)} finding(s))")
            if target.reason:
                lines.append(f"    {target.reason}")
            if target.next_action:
                lines.append(f"    next: {target.next_action.get('kind')} "
                             f"{target.next_action.get('target')}")
        lines.append(f"  findings: {len(self.findings)} (leads, not confirmations)")
        for entry in self.payable:
            lines.append(f"  payable: {entry['target']} -> {entry['determination']} "
                         f"({entry['disposition']})")
            for blocker in entry.get("blockers", [])[:3]:
                lines.append(f"    blocker: {blocker}")
        return "\n".join(lines)


def load_mission_spec(path: str | Path) -> MissionSpec:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("a mission spec must be a JSON object")
    return MissionSpec.from_dict(data)


def _program_authorization(spec: MissionSpec) -> dict:
    program = spec.program
    if not program:
        return spec.authorization
    return {
        "program": program.get("program") or spec.name,
        "authorized_by": program.get("authorized_by") or "",
        "scope": list(program.get("scope") or []),
    }


def _authorized(authorization: dict) -> tuple[bool, str]:
    missing = [name for name in _AUTHORIZATION_FIELDS
               if not authorization.get(name)]
    if missing:
        return False, ("mission refused: the authorization is missing "
                       + ", ".join(missing))
    return True, ""


def _gate_findings(spec: MissionSpec, report: "MissionReport") -> None:
    """Assess every FOUND witness against the program's own published policy."""
    program = spec.program
    if not program or not report.findings:
        return
    text = str(program.get("policy_text") or "")
    policy = PolicyNormalizer().normalize(
        text,
        program=str(program.get("program") or spec.name),
        source_url=str(program.get("policy_url") or ""),
        version=str(program.get("policy_revision") or ""),
        retrieved_at=str(program.get("retrieved_at") or "") or None,
    )
    store = EvidenceStore(spec.evidence_root)
    for entry in report.findings:
        finding = entry["finding"]
        poc = next((t.poc for t in report.targets if t.path == entry["target"]), {})
        evidence_refs: list[str] = []
        reproduction_status = "MODEL"
        if poc:
            status = str(poc.get("status") or "").strip().upper()
            reproduction_status = {
                "PASS": "POC_PASS", "FAIL": "POC_FAIL",
                "BLOCKED": "POC_BLOCKED", "INCOMPLETE": "POC_INCOMPLETE",
            }.get(status, "MODEL")
            try:
                stored = store.put_json(poc, kind="poc-outcome",
                                        description="source-level PoC outcome")
                evidence_refs.append(stored.evidence_id)
                if poc.get("solidity"):
                    stored_src = store.put_text(str(poc["solidity"]), kind="poc-source",
                                                description="rendered Foundry PoC")
                    evidence_refs.append(stored_src.evidence_id)
            except OSError:
                evidence_refs = []
        review_independence = ""
        reviewer = ""
        if reproduction_status == "POC_PASS" and spec.review is not None:
            try:
                outcome = spec.review(
                    f"PoC PASS for {entry['target']}: "
                    f"{finding.get('action') or finding.get('sequence') or ''}")
                if getattr(outcome, "independent", False):
                    review_independence = "INDEPENDENT_MODEL"
                    reviewer = str(getattr(outcome, "model", "") or "")
                    reproduction_status = "CONFIRMED"
                else:
                    independence = getattr(outcome, "independence", "SAME_MODEL")
                    review_independence = str(
                        getattr(independence, "value", independence) or "SAME_MODEL")
            except Exception:  # noqa: BLE001 -- a crashed review is unrecorded
                review_independence = "UNRECORDED"
        deployment_verified = False
        deployment_truth: dict = {}
        affected_deployment = str(entry["target"])
        binding = spec.deployment
        if binding is not None:
            truth = (binding.get("truth") if isinstance(binding, dict)
                     else getattr(binding, "truth", None)) or {}
            bound = (binding.get("bound") if isinstance(binding, dict)
                     else getattr(binding, "bound", False))
            address = (binding.get("address") if isinstance(binding, dict)
                       else getattr(binding, "address", "")) or ""
            if bound and validate_deployment_truth(truth)[0]:
                deployment_verified = True
                deployment_truth = dict(truth)
                affected_deployment = address or affected_deployment
        record = CandidateRecord(
            candidate_id=str(finding.get("action") or finding.get("sequence") or "candidate"),
            target=str(entry["target"]),
            component=str(program.get("component") or ""),
            program=str(policy.program),
            policy_url=str(policy.source_url),
            policy_verified_at=str(policy.retrieved_at),
            policy_revision=str(policy.version),
            policy_sha256=str(policy.source_sha256),
            policy_text=str(policy.source_text),
            in_scope_assets=list(policy.in_scope_assets()),
            out_of_scope_assets=list(policy.out_of_scope_assets()),
            exclusions=list(policy.known_issues) + list(policy.testing_restrictions),
            severity_criteria=dict(policy.severity_definitions),
            required_impact=str(policy.poc_standard),
            reward_conditions=str(policy.payouts),
            demonstrated_impact=str(finding.get("value") or finding.get("status") or ""),
            attacker_prerequisites=["unprivileged caller"],
            reproduction_status=reproduction_status,
            evidence_refs=evidence_refs,
            review_independence=review_independence,
            reviewer=reviewer,
            root_cause=str(finding.get("action") or ""),
            affected_deployment=affected_deployment,
            deployment_verified=deployment_verified,
            deployment_truth=deployment_truth,
            program_severity=str(finding.get("severity") or ""),
            asset_scope="in_scope",
            known_or_fixed=None,
            duplicate_check=str(program.get("duplicate_check") or ""),
            reward_available=True,
        )
        # The program's own known-issue corpus is read before any payable
        # determination. No corpus is recorded UNVERIFIED, never "novel".
        apply_known_issues(record, spec.known_issues)
        outcome = gate(record)
        report.payable.append({
            "target": entry["target"],
            "finding": finding,
            "disposition": outcome.disposition,
            "determination": outcome.determination,
            "label": outcome.label,
            "policy_verified": outcome.policy_verified,
            "evidence_refs": list(evidence_refs),
            "blockers": list(outcome.blockers),
            "reasons": list(outcome.reasons),
        })


def _in_scope(path: str, scopes: list[str]) -> bool:
    if not scopes:
        return False
    resolved = Path(path).resolve()
    for scope in scopes:
        base = Path(str(scope)).resolve()
        if resolved == base or base in resolved.parents:
            return True
    return False


def run_mission(spec: MissionSpec, *,
                drive_fn: Optional[Callable[..., Any]] = None,
                compatibility: object = None) -> MissionReport:
    """Run the mission: authorization, scope, budget, then the drive loop."""
    run = drive_fn or drive
    authorization = _program_authorization(spec)
    report = MissionReport(name=spec.name, authorization=dict(authorization))
    ok, reason = _authorized(authorization)
    if not ok:
        report.reason = reason
        report.trace.append(reason)
        return report
    report.authorized = True
    scopes = [str(s) for s in (authorization.get("scope") or [])]
    if not spec.targets:
        report.verdict = "NO_FINDING"
        report.reason = "the mission has no targets"
        return report

    remaining = int(spec.budget)
    for target in spec.targets:
        if not _in_scope(target.path, scopes):
            report.targets.append(TargetResult(
                path=target.path, status="REFUSED",
                reason="the target is outside the authorized scope"))
            report.trace.append(f"refused {target.path}: outside the authorized scope")
            continue
        if remaining <= 0:
            report.targets.append(TargetResult(
                path=target.path, status="BUDGET_EXHAUSTED",
                reason="the mission budget is spent"))
            report.trace.append(f"budget exhausted before {target.path}")
            continue
        per_target = max(1, remaining)
        try:
            with self_test_authority("autonomy-mission"):
                result = run(target.path, budget=per_target, compatibility=compatibility,
                             run_poc=bool(spec.program),
                             evidence_root=spec.evidence_root)
        except Exception as exc:  # noqa: BLE001 -- a crashed target is a result
            report.targets.append(TargetResult(
                path=target.path, status="ERROR",
                reason=f"{type(exc).__name__}: {exc}"))
            report.trace.append(f"error on {target.path}: {type(exc).__name__}")
            continue
        remaining -= max(1, getattr(result, "actions_used", 0) or 1)
        action = getattr(result, "next_action", None)
        next_action = action.as_dict() if action is not None else {}
        target_result = TargetResult(
            path=target.path,
            status=str(getattr(result, "status", "ERROR")),
            contracts=int(getattr(result, "contracts", 0) or 0),
            functions=int(getattr(result, "functions", 0) or 0),
            findings=list(getattr(result, "findings", []) or []),
            next_action=next_action,
        )
        if spec.program and target_result.status == "FOUND":
            try:
                from ..pipeline import PipelineConfig, run_source_pipeline

                with self_test_authority("autonomy-poc"):
                    cfg = PipelineConfig(source_path=target.path, run_poc=True)
                    if spec.poc_runner is not None:
                        cfg.poc_runner = spec.poc_runner
                    pipeline = run_source_pipeline(cfg)
                target_result.poc = dict(pipeline.poc or {})
            except Exception as exc:  # noqa: BLE001 -- a crashed PoC is a result
                target_result.poc = {"status": "ERROR",
                                     "detail": f"{type(exc).__name__}: {exc}"}
        report.targets.append(target_result)
        for finding in target_result.findings:
            report.findings.append({"target": target.path, "finding": finding})
        report.trace.append(f"{target.path}: {target_result.status}")

    _gate_findings(spec, report)
    statuses = [t.status for t in report.targets]
    if any(entry["determination"] in ("PAYABLE", "POTENTIALLY PAYABLE")
           for entry in report.payable):
        report.verdict = "PAYABLE_CANDIDATE"
    elif "FOUND" in statuses:
        report.verdict = "FOUND"
    elif any(s in ("UNMODELLED", "NO_SURFACE", "ERROR", "BLOCKED") for s in statuses):
        report.verdict = "INCOMPLETE"
    elif all(s == "REFUSED" for s in statuses):
        report.verdict = "REFUSED"
    elif all(s == "BUDGET_EXHAUSTED" for s in statuses):
        report.verdict = "BUDGET_EXHAUSTED"
    else:
        report.verdict = "NO_FINDING"
    return report
