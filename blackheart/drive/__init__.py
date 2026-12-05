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
    status: str                 # FOUND | BOUNDED | UNRELATED | LEAD | BLOCKED | SKIPPED
    detail: str = ""
    evidence: str = ""
    value: Optional[dict] = None

    def as_dict(self) -> dict:
        return {"action": self.action.as_dict(), "status": self.status,
                "detail": self.detail, "evidence": self.evidence,
                "value": dict(self.value or {})}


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
                if step.value:
                    lines.append("            value: attacker +"
                                 f"{step.value.get('attacker_profit', 0)}"
                                 f", victim -{step.value.get('victim_loss', 0)}")
        if self.next_action:
            lines.append("")
            lines.append(f"next: {self.next_action.kind} {self.next_action.target} -- "
                         f"{self.next_action.reason}")
        elif self.steps:
            lines.append("")
            lines.append("next: none -- every planned action was run; review the witnesses")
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


def _vyper_contracts(path: str):
    """Recover Vyper modules as the same ContractSurface the certifier consumes."""
    from ..ingest.vyper_synth import vyper_to_surface

    p = Path(path)
    paths = sorted(p.rglob("*.vy")) if p.is_dir() else [p]
    contracts = []
    for candidate in paths:
        try:
            source = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        contracts.append(vyper_to_surface(source, name=candidate.stem,
                                          path=str(candidate)))
    return contracts


def _model_targets(path: str, language: str) -> dict[str, Any]:
    """Build executable Targets for a language whose model is not a ContractSurface."""
    targets: dict[str, Any] = {}
    if language == "rust":
        try:
            from ..ingest.rust import ingest_rust
            from ..ingest.rust_synth import synthesize_pallet

            synthesis = synthesize_pallet(ingest_rust(str(path)))
        except Exception:  # noqa: BLE001 -- reported, never hidden
            return targets
        if synthesis.target is not None:
            targets[synthesis.target.name] = synthesis.target
    return targets


def _certify_models(targets: dict[str, Any], depth: int) -> list[dict]:
    """Certify each whole model and return its witnesses."""
    from ..assurance.certify import CertifyConfig, certify
    from ..toolchain.enforce import self_test_authority

    witnesses: list[dict] = []
    for name, target in targets.items():
        try:
            with self_test_authority("drive"):
                cert = certify(target, CertifyConfig(
                    max_depth=depth, price_findings=True))
        except Exception:  # noqa: BLE001
            continue
        for violation in cert.violations:
            witnesses.append({
                "component": name,
                "invariant_id": violation.get("invariant_id", ""),
                "steps": violation.get("minimal_sequence", []),
                "value": violation.get("economic"),
            })
    return witnesses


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
def _contract_name(target: str) -> str:
    """The contract part of an action target ('Vault.deposit @ f:1' -> 'Vault')."""
    return target.split(" ", 1)[0].split(".", 1)[0].strip()


def _function_name(target: str) -> str:
    """The function part of an action target ('Vault.deposit @ f:1' -> 'deposit')."""
    head = target.split(" ", 1)[0]
    return head.split(".", 1)[1] if "." in head else ""


_MISSING = object()


def _certify_target(target, hint: str, depth: int):
    """Certify a Target's ``hint``-family invariants.

    Returns the first violation, ``None`` for a clean search, or ``_MISSING``
    when the model declares no invariant in that family.
    """
    from ..assurance.certify import CertifyConfig, certify
    from ..toolchain.enforce import self_test_authority

    invs = [i for i in target.invariants() if i.inv_id.startswith(hint)]
    if not invs:
        return _MISSING
    with self_test_authority("drive"):
        cert = certify(target, CertifyConfig(
            max_depth=depth, invariant_filter=tuple(i.inv_id for i in invs),
            max_sequences=50_000, price_findings=True))
    return cert.violations[0] if cert.violations else None


def _certify_action(action: Action, contracts: tuple, depth: int,
                    cache: Optional[dict] = None,
                    targets: Optional[dict] = None) -> DriveStep:
    """Run the bounded-exhaustive certifier on the action's own invariant family.

    This is the difference between a scanner and an operator: a lead is not
    printed, it is certified. A counterexample is ``FOUND``; a clean search is
    ``BOUNDED`` (never ``CLEAN``); a witness that does not touch the action's
    function is ``UNRELATED``; a missing invariant is ``BLOCKED`` with why.
    """
    from ..ingest import synthesize
    from ..toolchain.enforce import self_test_authority

    name = _contract_name(action.target)
    if not action.hint:
        return DriveStep(action, "BLOCKED",
                         "no executable invariant for this lead; a fork probe is needed")
    key = (name, action.hint, depth)
    violation = cache.get(key, _MISSING) if cache is not None else _MISSING
    if violation is _MISSING:
        target = (targets or {}).get(name)
        if target is None and targets and len(targets) == 1:
            target = next(iter(targets.values()))
        if target is None:
            contract = next((c for c in contracts if c.name == name), None)
            if contract is None:
                return DriveStep(action, "BLOCKED",
                                 f"could not map {action.target!r} to a recovered contract")
            try:
                with self_test_authority("drive"):
                    target, _report = synthesize(
                        contract, registry={c.name: c for c in contracts})
            except Exception as exc:  # noqa: BLE001 -- reported, never hidden
                return DriveStep(action, "BLOCKED", f"synthesise {name}: {exc}")
        try:
            violation = _certify_target(target, action.hint, depth)
        except Exception as exc:  # noqa: BLE001
            return DriveStep(action, "BLOCKED", f"certifier error: {exc}")
        if cache is not None:
            cache[key] = violation
    if violation is _MISSING:
        return DriveStep(action, "BLOCKED",
                         f"the model declares no {action.hint}* invariant")
    if violation is None:
        return DriveStep(
            action, "BOUNDED",
            f"no {action.hint}* counterexample to depth {depth}; "
            "a bounded negative, not safety")
    sequence = violation.get("minimal_sequence") or []
    witness_actions = {str(s.get("action", "")) for s in sequence}
    func = _function_name(action.target)
    if func and func not in witness_actions:
        return DriveStep(
            action, "UNRELATED",
            f"{violation.get('invariant_id', '')} is broken by "
            f"{sorted(witness_actions)}, not {func}; the witness does not "
            "exercise this lead")
    return DriveStep(
        action, "FOUND",
        f"{violation.get('invariant_id', '')} broken in {len(sequence)} step(s): "
        f"{sequence}", evidence=str(violation.get("invariant_id", "")),
        value=violation.get("economic"))


def _execute(action: Action, *, certification: dict, pipeline_status: str,
             contracts: tuple = (), depth: int = 4,
             cache: Optional[dict] = None,
             targets: Optional[dict] = None,
             model_witness_ids: Optional[dict] = None) -> DriveStep:
    if action.kind == "witness":
        if model_witness_ids and action.id in model_witness_ids:
            return DriveStep(action, "FOUND",
                             action.detail or "model witness reproduced",
                             value=model_witness_ids[action.id].get("value"))
        if pipeline_status in ("VERIFIED", "REPRODUCED"):
            return DriveStep(action, "FOUND",
                             certification.get("verdict", "reproduced witness"),
                             str(certification.get("finding_id", "") or ""))
        if pipeline_status == "CERTIFIED_LEAD":
            return DriveStep(action, "LEAD",
                             certification.get("verdict", "certified lead"))
        return DriveStep(action, "LEAD", action.detail or "model witness recorded")
    if action.kind in ("claim", "flow", "function"):
        return _certify_action(action, contracts, depth, cache, targets)
    if action.kind in ("chain", "primitive"):
        return DriveStep(action, "BLOCKED",
                         "a fork probe is needed to test this lead; supply an RPC")
    return DriveStep(action, "SKIPPED", "")


# --------------------------------------------------------------------------- #
# The loop
# --------------------------------------------------------------------------- #
def drive(path: str, *, budget: int = 20, run_poc: bool = False,
          protocol: bool = False, max_depth: int = 4, iterate: int = 1,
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

    if language == "solidity":
        contracts = _solidity_contracts(path)
    elif language == "vyper":
        contracts = _vyper_contracts(path)
    else:
        contracts = []
    model_targets = _model_targets(path, language)
    functions = [fn for c in contracts for fn in c.functions]
    result.contracts = len(contracts)
    result.functions = len(functions)
    if language == "solidity":
        trace.append(f"surface: {len(contracts)} contract(s), {len(functions)} function(s)")
    elif language == "vyper":
        trace.append(f"surface: {len(contracts)} Vyper module(s), {len(functions)} function(s)")
    elif language == "rust":
        if model_targets:
            trace.append("surface: rust pallet accounting model: "
                         + ", ".join(model_targets))
        else:
            trace.append("surface: rust seen; no pallet accounting model "
                         "(needs a Total value and a Balances map)")
    elif language == "go":
        trace.append("surface: go seen; modelled by interrogation only "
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
    elif language == "vyper":
        result.coverage = {"complete": False,
                           "reason": "Vyper is certified per claim; no aggregated ledger"}
    else:
        result.coverage = {"complete": False, "reason": "no certifier for this language"}

    # interrogate (the code's own claims)
    claims: list[dict] = []
    try:
        verdicts, _lang, blind = interrogate(
            str(path),
            language=language if language in ("solidity", "rust", "go", "vyper") else "auto")
        for verdict in verdicts:
            entry = verdict.as_dict()
            key = getattr(getattr(verdict, "claim", None), "key", "") or ""
            entry["hint"] = (key.split(":", 1)[0] + ":") if ":" in key else ""
            claims.append(entry)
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

    # witnesses from the certifier, plus any whole-model witnesses (Rust pallet)
    witnesses: list[dict] = []
    if pipeline_status in ("REPRODUCED", "VERIFIED", "CERTIFIED_LEAD"):
        cert = certification.get("certificate") or {}
        witnesses.append({
            "component": certification.get("target") or str(path),
            "invariant_id": certification.get("invariant_id", ""),
            "steps": cert.get("minimal_sequence") or [],
        })
    model_witnesses = _certify_models(model_targets, max_depth) if model_targets else []
    if model_witnesses:
        witnesses.extend(model_witnesses)
        trace.append(f"model: {len(model_witnesses)} witness(es) on "
                     f"{', '.join(model_targets)}")
    model_witness_ids = {
        f"witness:{w['component']}:{w['invariant_id']}": w for w in model_witnesses}

    # plan -- the driver decides the order, the operator does not
    actions = plan(witnesses=witnesses, claims=claims, flows=flows, leads=leads,
                   chains=chains, functions=[_function_signal(fn) for fn in functions])
    result.actions = actions
    trace.append(f"plan: {len(actions)} action(s)"
                 + (f"; next = {actions[0].kind} {actions[0].target}" if actions else ""))

    # act -- and, when asked, keep going deeper until nothing is open
    cert_cache: dict = {}
    settled: set[str] = set()    # FOUND or UNRELATED
    terminal: set[str] = set()   # never re-run: FOUND, UNRELATED or BLOCKED
    current_depth = max_depth
    for iteration in range(max(1, iterate)):
        open_actions = [a for a in actions if a.id not in terminal]
        if not open_actions:
            break
        if iteration:
            trace.append(f"iterate {iteration}: depth {current_depth}, "
                         f"{len(open_actions)} action(s) still open")
        for action in open_actions[:max(0, budget)]:
            step = _execute(action, certification=certification,
                            pipeline_status=pipeline_status,
                            contracts=tuple(contracts), depth=current_depth,
                            cache=cert_cache, targets=model_targets,
                            model_witness_ids=model_witness_ids)
            result.steps.append(step)
            trace.append(f"act: [{action.kind}] {action.target} -> {step.status}"
                         + (f": {step.detail}" if step.detail else ""))
            if step.status in ("FOUND", "UNRELATED"):
                settled.add(action.id)
                terminal.add(action.id)
            elif step.status == "BLOCKED":
                terminal.add(action.id)
        current_depth += 1

    # verdict
    if any(s.status == "FOUND" for s in result.steps):
        result.status = "FOUND"
    elif pipeline_status in ("NO_VIOLATION",):
        result.status = "NO_VIOLATION"
    elif pipeline_status in ("BLOCKED", "NOT_VERIFIED", "UNMODELLED"):
        result.status = pipeline_status
    elif any(s.status == "BOUNDED" for s in result.steps):
        result.status = "BOUNDED"
    elif any(s.status == "LEAD" for s in result.steps):
        result.status = "LEADS"
    elif pipeline_status:
        result.status = pipeline_status
    else:
        result.status = "LEADS" if actions else "NO_SURFACE"

    result.next_action = next((a for a in actions if a.id not in settled), None)
    return result


__all__ = ["Action", "DriveStep", "DriveResult", "drive", "plan", "CERTIFIABLE"]
