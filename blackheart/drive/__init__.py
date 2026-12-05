"""The self-directed driver: observe, certify, interrogate, ideate, plan, act.

It answers "what next" itself. The operator's only job is independent review.
It composes tested engines and introduces no new one; every action names the
engine that runs it and the reason it outranks the others, so the run is an
operator's log rather than a scanner report.

The driver is deliberately honest about coverage: a language it cannot model is
reported ``BLIND`` ("seen, not modelled"), never "clean"; a bounded negative is
``NO_VIOLATION`` *within the bound*, never a proof of safety.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .planner import Action, plan

#: Languages the certifier can execute end-to-end today.
CERTIFIABLE = frozenset({"solidity"})


@dataclass
class DriveStep:
    """One executed action and its outcome."""

    action: Action
    status: str                 # FOUND | LEAD | EXAMINED | BLOCKED | SKIPPED
    detail: str = ""
    evidence: str = ""

    def as_dict(self) -> dict:
        return {"action": self.action.as_dict(), "status": self.status,
                "detail": self.detail, "evidence": self.evidence}


@dataclass
class DriveResult:
    path: str
    status: str = "ERROR"
    language: str = ""
    contracts: int = 0
    functions: int = 0
    coverage: dict = field(default_factory=dict)
    certification: dict = field(default_factory=dict)
    actions: list[Action] = field(default_factory=list)
    steps: list[DriveStep] = field(default_factory=list)
    next_action: Optional[Action] = None
    trace: list[str] = field(default_factory=list)

    @property
    def findings(self) -> list[dict]:
        return [s.as_dict() for s in self.steps if s.status == "FOUND"]

    def as_dict(self) -> dict:
        return {
            "path": self.path,
            "status": self.status,
            "language": self.language,
            "contracts": self.contracts,
            "functions": self.functions,
            "coverage": dict(self.coverage),
            "certification": dict(self.certification),
            "plan": [a.as_dict() for a in self.actions],
            "steps": [s.as_dict() for s in self.steps],
            "next_action": self.next_action.as_dict() if self.next_action else None,
            "findings": self.findings,
            "trace": list(self.trace),
        }

    def render(self) -> str:
        lines = [f"# drive {self.path}", f"status: {self.status}",
                 f"language: {self.language}  contracts: {self.contracts}  "
                 f"functions: {self.functions}"]
        lines.append("")
        lines.append("## operator log")
        lines.extend(f"  {line}" for line in self.trace)
        if self.actions:
            lines.append("")
            lines.append("## plan (next first)")
            for action in self.actions:
                lines.append(f"  [{action.priority:>3}] {action.kind:<9} "
                             f"{action.target} -- {action.reason}")
        if self.steps:
            lines.append("")
            lines.append("## executed")
            for step in self.steps:
                lines.append(f"  {step.status:<9} {step.action.kind} {step.action.target}"
                             + (f": {step.detail}" if step.detail else ""))
        if self.next_action:
            lines.append("")
            lines.append(f"next: {self.next_action.kind} {self.next_action.target} -- "
                         f"{self.next_action.reason}")
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Observe
# --------------------------------------------------------------------------- #
def _sol_files(path: str) -> dict[str, str]:
    p = Path(path)
    if p.is_file():
        try:
            return {str(p): p.read_text(encoding="utf-8", errors="replace")}
        except OSError:
            return {}
    files: dict[str, str] = {}
    for item in sorted(p.rglob("*.sol")):
        try:
            files[str(item)] = item.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return files


def _solidity_contracts(path: str):
    from ..ingest.solidity import scan_source

    contracts = []
    for file_path, text in _sol_files(path).items():
        contracts.extend(scan_source(text, file_path))
    return contracts


_GUARD_WORDS = ("msg.sender == owner", "msg.sender==owner", "onlyOwner", "only_owner",
                "require(msg.sender", "require(owner", "has_one", "ensure!",
                "if msg.sender != owner", "require(_msgSender()")


def _function_signal(fn: Any) -> dict:
    body = getattr(fn, "body", "") or ""
    visibility = getattr(fn, "visibility", "") or ""
    externally_callable = visibility in ("public", "external") or bool(
        getattr(fn, "is_dispatchable", False))
    guarded = any(word in body for word in _GUARD_WORDS) or any(
        m in ("onlyOwner", "only_owner", "requires_auth", "auth")
        for m in (getattr(fn, "modifiers", ()) or ()))
    moves_value = any(tok in body for tok in (
        "transfer(", "send(", ".call{", "balanceOf[", "balances[", "+= ", "-= "))
    has_arith = any(tok in body for tok in (" + ", " - ", " * ", " / "))
    has_ext = any(tok in body for tok in (".call(", ".transfer(", ".send(", "invoke("))
    name = getattr(fn, "name", "")
    contract = getattr(fn, "contract", "")
    return {
        "target": f"{contract}.{name}",
        "name": name,
        "unguarded": externally_callable and not guarded,
        "moves_value": moves_value,
        "has_arithmetic": has_arith,
        "has_external_call": has_ext,
        "detail": f"{contract}.{name} ({visibility}, "
                  f"{getattr(fn, 'mutability', '')}) line {getattr(fn, 'line', 0)}",
    }


# --------------------------------------------------------------------------- #
# Act
# --------------------------------------------------------------------------- #
def _execute(action: Action, *, certification: dict, pipeline_status: str) -> DriveStep:
    if action.kind == "witness":
        if pipeline_status in ("VERIFIED", "REPRODUCED"):
            return DriveStep(action, "FOUND",
                             certification.get("verdict", "reproduced witness"),
                             str(certification.get("finding_id", "") or ""))
        if pipeline_status == "CERTIFIED_LEAD":
            return DriveStep(action, "LEAD",
                             certification.get("verdict", "certified lead"))
        return DriveStep(action, "LEAD", action.detail or "model witness recorded")
    if action.kind == "claim":
        return DriveStep(action, "LEAD", action.detail or "claim verdict recorded")
    if action.kind in ("flow", "chain", "primitive"):
        return DriveStep(action, "LEAD", action.detail)
    if action.kind == "function":
        return DriveStep(action, "EXAMINED",
                         "the certifier covered this surface; no witness at this depth")
    return DriveStep(action, "SKIPPED", "")


# --------------------------------------------------------------------------- #
# The loop
# --------------------------------------------------------------------------- #
def drive(path: str, *, budget: int = 20, run_poc: bool = False,
          protocol: bool = False, max_depth: int = 4,
          findings_root: str = "research/private/findings",
          evidence_root: str = "research/private/evidence",
          compatibility: Any = None) -> DriveResult:
    """Run the self-directed loop over ``path`` and return the operator log."""
    from ..ingest import detect_language
    from ..interrogate import interrogate

    result = DriveResult(path=str(path))
    trace = result.trace

    language = detect_language(str(path))
    result.language = language
    trace.append(f"observe: language={language}")

    contracts = _solidity_contracts(path) if language == "solidity" else []
    functions = [fn for c in contracts for fn in c.functions]
    result.contracts = len(contracts)
    result.functions = len(functions)
    if language == "solidity":
        trace.append(f"surface: {len(contracts)} contract(s), {len(functions)} function(s)")
    elif language in ("rust", "go", "vyper"):
        trace.append(f"surface: {language} seen; modelled by interrogation only "
                     "(no certifier for this language yet)")
    else:
        trace.append(f"surface: {language} seen but not modelled -- BLIND, never 'clean'")

    # certify (the deep engine)
    pipeline_status = ""
    certification: dict = {}
    if language == "solidity":
        try:
            from ..pipeline import PipelineConfig, run_source_pipeline

            pipeline = run_source_pipeline(PipelineConfig(
                source_path=str(path), protocol=protocol, max_depth=max_depth,
                run_poc=run_poc, write_finding=False,
                findings_root=findings_root, evidence_root=evidence_root,
                dataflow=True, manipulation=True, compatibility=compatibility))
            pipeline_status = pipeline.status
            certification = pipeline.to_dict()
            result.certification = certification
            result.coverage = certification.get("coverage", {})
            trace.append(f"certify: {pipeline.status} -- {pipeline.verdict_line()}")
        except Exception as exc:  # noqa: BLE001 -- reported, never hidden
            trace.append(f"certify: ERROR {exc}")
    else:
        result.coverage = {"complete": False, "reason": "no certifier for this language"}

    # interrogate (the code's own claims)
    claims: list[dict] = []
    try:
        verdicts, _lang, blind = interrogate(str(path))
        claims = [v.as_dict() for v in verdicts]
        falsified = sum(1 for c in claims if c.get("status") == "FALSIFIED")
        survived = sum(1 for c in claims if c.get("status") == "SURVIVED")
        untested = sum(1 for c in claims if c.get("status") == "UNTESTABLE")
        trace.append(f"interrogate: {falsified} FALSIFIED, {survived} SURVIVED, "
                     f"{untested} UNTESTABLE" + (f"; blind {', '.join(blind)}" if blind else ""))
    except Exception as exc:  # noqa: BLE001
        trace.append(f"interrogate: ERROR {exc}")

    # manipulation ideation + dataflow (Solidity surfaces only)
    leads: list[dict] = []
    chains: list[dict] = []
    flows: list[dict] = []
    if contracts:
        try:
            from ..manipulation.chains import compose_chains
            from ..manipulation.match import match_contracts

            reports = match_contracts(contracts)
            leads = [c.to_dict() for report in reports for c in report.leads]
            chains = [ch.to_dict() for report in reports
                      for ch in compose_chains(report)]
            trace.append(f"manipulation: {len(leads)} lead(s), {len(chains)} chain(s)")
        except Exception as exc:  # noqa: BLE001
            trace.append(f"manipulation: ERROR {exc}")
        try:
            from ..dataflow.ssa import analyse_source

            dataflow = analyse_source(_sol_files(path))
            flows = [f.to_dict() for f in dataflow.unprivileged]
            trace.append(f"dataflow: {len(flows)} unprivileged flow(s)")
        except Exception as exc:  # noqa: BLE001
            trace.append(f"dataflow: ERROR {exc}")

    # witnesses from the certifier
    witnesses: list[dict] = []
    if pipeline_status in ("REPRODUCED", "VERIFIED", "CERTIFIED_LEAD"):
        cert = certification.get("certificate") or {}
        witnesses.append({
            "component": certification.get("target") or str(path),
            "invariant_id": certification.get("invariant_id", ""),
            "steps": cert.get("minimal_sequence") or [],
        })

    # plan -- the driver decides the order, the operator does not
    actions = plan(witnesses=witnesses, claims=claims, flows=flows, leads=leads,
                   chains=chains, functions=[_function_signal(fn) for fn in functions])
    result.actions = actions
    trace.append(f"plan: {len(actions)} action(s)"
                 + (f"; next = {actions[0].kind} {actions[0].target}" if actions else ""))

    # act
    for action in actions[:max(0, budget)]:
        step = _execute(action, certification=certification,
                        pipeline_status=pipeline_status)
        result.steps.append(step)
        trace.append(f"act: [{action.kind}] {action.target} -> {step.status}"
                     + (f": {step.detail}" if step.detail else ""))

    # verdict
    if any(s.status == "FOUND" for s in result.steps):
        result.status = "FOUND"
    elif pipeline_status in ("NO_VIOLATION",):
        result.status = "NO_VIOLATION"
    elif pipeline_status in ("BLOCKED", "NOT_VERIFIED", "UNMODELLED"):
        result.status = pipeline_status
    elif any(s.status == "LEAD" for s in result.steps):
        result.status = "LEADS"
    elif pipeline_status:
        result.status = pipeline_status
    else:
        result.status = "LEADS" if actions else "NO_SURFACE"

    result.next_action = next(
        (a for a in actions if a.id not in {s.action.id for s in result.steps
                                            if s.status == "FOUND"}), None)
    return result


__all__ = ["Action", "DriveStep", "DriveResult", "drive", "plan", "CERTIFIABLE"]
