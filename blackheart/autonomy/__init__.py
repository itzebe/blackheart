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
from pathlib import Path
from typing import Any, Callable, Optional

from ..drive import drive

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


@dataclass
class MissionSpec:
    name: str
    authorization: dict = field(default_factory=dict)
    targets: list[TargetSpec] = field(default_factory=list)
    budget: int = 20

    @classmethod
    def from_dict(cls, data: dict) -> "MissionSpec":
        return cls(
            name=str(data.get("name") or "mission"),
            authorization=dict(data.get("authorization") or {}),
            targets=[TargetSpec.from_dict(t) for t in (data.get("targets") or [])],
            budget=int(data.get("budget") or 20),
        )


@dataclass
class TargetResult:
    path: str
    status: str
    contracts: int = 0
    functions: int = 0
    findings: list[dict] = field(default_factory=list)
    next_action: dict = field(default_factory=dict)
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "status": self.status,
            "contracts": self.contracts,
            "functions": self.functions,
            "findings": list(self.findings),
            "next_action": dict(self.next_action),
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
        return "\n".join(lines)


def load_mission_spec(path: str | Path) -> MissionSpec:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("a mission spec must be a JSON object")
    return MissionSpec.from_dict(data)


def _authorized(spec: MissionSpec) -> tuple[bool, str]:
    missing = [name for name in _AUTHORIZATION_FIELDS
               if not spec.authorization.get(name)]
    if missing:
        return False, ("mission refused: the authorization is missing "
                       + ", ".join(missing))
    return True, ""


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
    report = MissionReport(name=spec.name, authorization=dict(spec.authorization))
    ok, reason = _authorized(spec)
    if not ok:
        report.reason = reason
        report.trace.append(reason)
        return report
    report.authorized = True
    scopes = [str(s) for s in (spec.authorization.get("scope") or [])]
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
            result = run(target.path, budget=per_target, compatibility=compatibility)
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
        report.targets.append(target_result)
        for finding in target_result.findings:
            report.findings.append({"target": target.path, "finding": finding})
        report.trace.append(f"{target.path}: {target_result.status}")

    statuses = [t.status for t in report.targets]
    if "FOUND" in statuses:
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
