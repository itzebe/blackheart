"""Close the loop: verified deployment -> model -> price -> verify -> finding.

Every stage of this path already existed. What was missing was one operation that
runs them in order and refuses to upgrade a lead:

1. attest the deployment (read-only, Sourcify);
2. scan the verified source and synthesise an executable model;
3. certify a violating sequence with the bounded-exhaustive certifier;
4. price the sequence with the universal value engine;
5. independently re-run it in a fresh model and, when supplied, against a
   guarded control;
6. write a findings record -- ``CONFIRMED`` only when the independent verifier
   established the disposition *and* the caller established scope/authorization;
   otherwise ``STRONGLY_SUPPORTED``, with the missing control or scope named.

This module introduces no engine. It composes
:mod:`blackheart.ingest.verified`, :mod:`blackheart.value`,
:mod:`blackheart.statespace.verify`, :mod:`blackheart.evidence` and
:mod:`blackheart.findings`, and carries each module's own verdict. A model-level
reproduction is not a Foundry PoC; the result says so, and no finding is written
for a merely certified lead.
"""

from __future__ import annotations

import hashlib
import json
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional

from .evidence import EvidenceStore
from .findings import FindingRecord, FindingRepository, FindingVerdict
from .ingest.solidity import scan_source
from .ingest.verified import (
    VerifiedModel,
    best_contract,
    build_verified_model,
    source_files,
)
from .models import AttackStep, ReviewIndependence
from .pocgen import execute_source_poc, render_source_poc
from .statespace.explore import Violation
from .statespace.verify import IndependentSequenceVerifier, VerifyConfig
from .toolchain.enforce import (
    CompatibilityError,
    ExecutionTarget,
    guarded,
    require_execution_authorized,
)
from .value import analyse
from .verified_source import Attestation, attest

PIPELINE_STAGES: tuple[str, ...] = (
    "attest", "model", "certify", "price", "verify", "evidence", "finding",
)


@dataclass
class PipelineStage:
    """What one stage did, in the stage's own words."""

    stage: str
    status: str = "SKIPPED"
    summary: str = ""
    detail: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"stage": self.stage, "status": self.status,
                "summary": self.summary, "detail": self.detail}


@dataclass
class PipelineConfig:
    """Inputs and budgets for one close-the-loop run."""

    chain_id: int
    address: str
    control_address: str = ""
    max_depth: int = 4
    #: Identity the compatibility record is bound to. Empty repository/commit
    #: default to the Sourcify source identity, which the result prints.
    repository: str = ""
    commit: str = ""
    findings_root: str = "research/private/findings"
    evidence_root: str = "research/private/evidence"
    reports_root: str = "research/private/reports"
    write_finding: bool = True
    write_report: bool = False
    reviewer: str = "deterministic-verifier"
    #: Three-valued on purpose. ``None`` is unestablished and can never yield a
    #: CONFIRMED finding; ``True`` must be an explicit operator assertion.
    in_scope: Optional[bool] = None
    authorization_gate_passed: Optional[bool] = None
    scope_reference: str = ""
    #: Optional RPC: when supplied, the deployed runtime is fetched and the
    #: verified source is recompiled and bound to it. Without it, source_bound is
    #: false and the finding says so.
    rpc: str = ""
    block: Optional[int] = None
    #: Render and run the certificate as a source-level Foundry test. A PoC that
    #: cannot be rendered is reported, never invented.
    run_poc: bool = False
    poc_timeout: int = 600
    run_mutation_audit: bool = False
    mutation_classes: tuple[str, ...] = ()
    #: Constructor arguments and a proxy deployment for the source PoC.
    constructor_args: list = field(default_factory=list)
    proxy: bool = False
    #: Injected for tests and for callers that already hold a record.
    compatibility: Any = None
    client: Any = None
    control_client: Any = None

    def to_dict(self) -> dict:
        return {
            "chain_id": self.chain_id,
            "address": self.address.lower(),
            "control_address": self.control_address.lower(),
            "max_depth": self.max_depth,
            "repository": self.repository,
            "commit": self.commit,
            "write_finding": self.write_finding,
            "write_report": self.write_report,
            "reviewer": self.reviewer,
            "in_scope": self.in_scope,
            "authorization_gate_passed": self.authorization_gate_passed,
            "scope_reference": self.scope_reference,
            "rpc": bool(self.rpc),
            "block": self.block,
            "run_poc": self.run_poc,
            "run_mutation_audit": self.run_mutation_audit,
            "mutation_classes": list(self.mutation_classes),
            "constructor_args": list(self.constructor_args),
            "proxy": self.proxy,
        }


@dataclass
class PipelineResult:
    """The whole loop, with the one honest status a caller can gate on."""

    address: str
    chain_id: int
    status: str = "ERROR"
    target: str = ""
    invariant_id: str = ""
    model: Optional[dict] = None
    deployment: dict = field(default_factory=dict)
    certificate: dict = field(default_factory=dict)
    poc: dict = field(default_factory=dict)
    mutation: dict = field(default_factory=dict)
    economic: dict = field(default_factory=dict)
    verification: dict = field(default_factory=dict)
    finding_id: str = ""
    finding_status: str = ""
    report_path: str = ""
    stages: list[PipelineStage] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    identity: dict = field(default_factory=dict)

    @property
    def confirmed(self) -> bool:
        return (self.status == "VERIFIED"
                and self.finding_status == FindingVerdict.CONFIRMED.value)

    def verdict_line(self) -> str:
        if self.status == "VERIFIED":
            acct = self.economic
            line = (f"VERIFIED: {self.invariant_id} reproduced independently in a fresh "
                    f"model and controlled at {self.target}")
            if acct.get("financial_impact_established"):
                line += (f"; attacker profit {acct.get('attacker_profit', 0)}, "
                         f"victim loss {acct.get('victim_loss', 0)}, "
                         f"value created {acct.get('value_created', 0)}")
            if self.finding_id:
                line += f". Finding {self.finding_id} ({self.finding_status})."
            return line
        if self.status == "REPRODUCED":
            return (f"REPRODUCED, NOT CONFIRMED: {self.invariant_id} reproduced in a "
                    f"fresh model, but " + "; ".join(self.reasons or
                    ["the discriminating control or scope was not established"]) +
                    ". This is a strong lead, not a confirmed vulnerability.")
        if self.status == "CERTIFIED_LEAD":
            return (f"CERTIFIED LEAD: {self.invariant_id} has a reproducible model "
                    f"witness, but the independent verifier did not establish it "
                    f"({self.verification.get('disposition', 'no disposition')}). "
                    "No finding was written.")
        if self.status == "NO_VIOLATION":
            return ("NO VIOLATION within the model bound. This is a bounded negative, "
                    "not a proof of safety; unmodelled statements and longer "
                    "sequences are outside it.")
        if self.status == "BLOCKED":
            return "BLOCKED: " + "; ".join(self.reasons or ["the compatibility gate refused"])
        if self.status == "NOT_VERIFIED":
            return "NOT VERIFIED: " + "; ".join(self.reasons or ["no verified source"])
        if self.status == "UNMODELLED":
            return "UNMODELLED: " + "; ".join(self.reasons or ["no executable surface"])
        return f"ERROR: {'; '.join(self.reasons) or 'the pipeline did not complete'}"

    def to_dict(self) -> dict:
        return {
            "chain_id": self.chain_id,
            "address": self.address.lower(),
            "status": self.status,
            "confirmed": self.confirmed,
            "target": self.target,
            "invariant_id": self.invariant_id,
            "model": self.model,
            "deployment": self.deployment,
            "certificate": self.certificate,
            "poc": self.poc,
            "mutation": self.mutation,
            "economic": self.economic,
            "verification": self.verification,
            "finding_id": self.finding_id,
            "finding_status": self.finding_status,
            "report_path": self.report_path,
            "stages": [s.to_dict() for s in self.stages],
            "reasons": list(self.reasons),
            "identity": dict(self.identity),
            "verdict": self.verdict_line(),
        }


def _stage(result: PipelineResult, stage: str, status: str,
           summary: str, detail: Optional[dict] = None) -> None:
    result.stages.append(PipelineStage(stage, status, summary, detail or {}))


def _contract_for(attestation: Attestation):
    files = source_files(attestation)
    if not files:
        return None
    try:
        contracts = tuple(
            contract for path, source in sorted(files.items())
            for contract in scan_source(source, path)
        )
    except Exception:  # noqa: BLE001 -- the model builder reports the scan failure
        return None
    return best_contract(contracts)


@contextmanager
def _guard(compatibility: Any, identity: ExecutionTarget) -> Iterator[None]:
    """Use the caller's record when given; otherwise inherit the ambient authority.

    With no record this inherits the enclosing authority, and refuses when there
    is none. This context never turns a missing record into permission.
    """
    if compatibility is None:
        # Inherit only. A pipeline with no record and no enclosing authority is
        # blocked here, before the model is built -- never silently ungated.
        require_execution_authorized(identity.name, "pipeline")
        yield
        return
    with guarded(compatibility, identity, "pipeline", grants=(identity.name,)):
        yield


def _build(config: PipelineConfig, att: Attestation, identity: ExecutionTarget,
           *, client: Any = None, runtime_code: Optional[bytes] = None) -> VerifiedModel:
    with _guard(config.compatibility, identity):
        return build_verified_model(
            config.chain_id, att.address, client=client, max_depth=config.max_depth,
            attestation=att, runtime_code=runtime_code,
        )


def _build_control(config: PipelineConfig, att: Attestation,
                   identity: ExecutionTarget,
                   runtime_code: Optional[bytes] = None) -> tuple[Optional[VerifiedModel], str]:
    try:
        model = _build(config, att, identity, client=config.control_client,
                       runtime_code=runtime_code)
    except CompatibilityError as exc:
        return None, f"control not authorized: {exc}"
    except Exception as exc:  # noqa: BLE001 -- a control failure must not sink the primary
        return None, f"control failed: {type(exc).__name__}: {exc}"
    if model.status not in ("CERTIFIED", "NO_VIOLATION") or model.target is None:
        return None, f"control model status {model.status}: {'; '.join(model.reasons)}"
    return model, ""


def _finding_id(chain_id: int, address: str, invariant_id: str, witness: list[dict]) -> str:
    payload = json.dumps({"chain": chain_id, "address": address.lower(),
                          "invariant": invariant_id, "witness": witness},
                         sort_keys=True, default=str)
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:10]
    return f"pipeline-{chain_id}-{address.lower()[:10]}-{digest}"


def _sequence_text(steps: list[AttackStep]) -> list[str]:
    return [
        f"{s.actor}: {s.action}({', '.join(f'{k}={v}' for k, v in sorted(s.params.items()))})"
        for s in steps
    ]


def _make_record(config: PipelineConfig, model: VerifiedModel, steps: list[AttackStep],
                 invariant_id: str, certificate: dict, economic: dict,
                 verification: dict, evidence_ids: list[str],
                 identity: ExecutionTarget, poc: Optional[dict] = None) -> FindingRecord:
    contract = model.contract or "contract"
    report = model.report
    path = report.path if report is not None else ""
    trace = certificate.get("trace") or []
    location = ""
    if trace:
        last = trace[-1]
        location = f"{last.get('action', '')} at step {last.get('index', '')}"
    acct = economic
    impact = acct.get("financial_impact_established", False)
    consequences = (
        f"attacker profit {acct.get('attacker_profit', 0)}, "
        f"victim loss {acct.get('victim_loss', 0)}, "
        f"protocol loss {acct.get('protocol_loss', 0)}, "
        f"value created {acct.get('value_created', 0)}, "
        f"repeatable={acct.get('repeatable', False)}"
        if impact else
        "state manipulation was reproduced; no tracked value movement, so financial "
        "impact is not established"
    )
    control_ok = (verification.get("checks", {}).get("control_integrity", {})
                  .get("passed") is True)
    return FindingRecord(
        finding_id=_finding_id(config.chain_id, config.address, invariant_id,
                               certificate.get("witness", [])),
        title=f"{invariant_id} violated in {contract} at {config.address.lower()}",
        target=config.address.lower(),
        component=f"ingest:{contract}",
        affected_version=identity.commit or model.binding.get("source_fingerprint", ""),
        category="value-conservation" if invariant_id.startswith("conservation:") else "invariant-violation",
        severity="unrated",
        security_boundary="unprivileged actor",
        attack_prerequisites=["verified source is available", "the modelled surface is reachable"],
        root_cause_file=path,
        root_cause_location=location,
        vulnerable_implementation=f"{contract} modelled from verified source",
        design_mistake=f"the declared invariant {invariant_id} is violated by an unprivileged sequence",
        why_controls_failed="the model has no guard or accounting step that preserves the invariant",
        hypothesis=f"an unprivileged actor can break {invariant_id} on {contract}",
        attacker_assumptions=["ordinary unprivileged account", "no owner or privileged role"],
        attack_preconditions=["the operation is externally callable"],
        attack_sequence=_sequence_text(steps),
        required_permissions="none beyond an ordinary account",
        exploitability="reproduced in the executable source model",
        consequences=consequences,
        repro_environment=(
            f"verified source model at chain {config.chain_id}, address {config.address.lower()}; "
            + ("source-level Foundry PoC: " + str(poc.get("status", ""))
               if poc else "Python statement-subset model (no Foundry PoC was run)")
        ),
        repro_steps=_sequence_text(steps),
        repro_commands=[
            f"blackheart pipeline --chain-id {config.chain_id} --address {config.address.lower()} "
            f"--max-depth {config.max_depth}"
        ],
        expected_behavior=f"{invariant_id} holds for every unprivileged sequence",
        observed_behavior=certificate.get("reason", "") or "the certifier found a violating witness",
        execution_result=(
            "PASS (Foundry)" if (poc or {}).get("status") == "PASS"
            else ("PASS (model)" if certificate.get("reproducible") else "INCOMPLETE")
        ),
        repro_success_rate="deterministic model re-run" if certificate.get("reproducible") else "",
        evidence_ids=evidence_ids,
        traces=[json.dumps(t, sort_keys=True, default=str) for t in trace],
        before_after=json.dumps({"economic": acct}, sort_keys=True, default=str),
        verification_methodology="independent re-run in a fresh model; guarded control when supplied",
        reviewer=config.reviewer,
        verification_result=json.dumps(verification, sort_keys=True, default=str),
        alternative_explanations=[
            "the invariant is too weak and does not discriminate intended behaviour"
        ] if not control_ok else [],
        false_positive_analysis=(
            "control integrity established" if control_ok else
            "no guarded control was established; the invariant could be non-discriminating"
        ),
        remaining_uncertainty=(
            "the model covers a fixed statement subset; unmodelled statements and longer "
            "sequences are outside the bound. A model-level reproduction is not a Foundry PoC. "
            "Severity is unrated: the program's official policy decides it."
        ),
        integrity_impact="value accounting or state invariant violated",
        affected_scope=f"{contract} at {config.address.lower()}",
        exploit_prerequisites=["verified source", "reachable unprivileged operation"],
        severity_justification="not assigned; eligibility and severity come from the program policy",
        recommended_fix=f"restore {invariant_id}; add a regression test for the witness sequence",
        invariants_to_restore=[invariant_id],
        regression_tests=["re-run the witness and assert the invariant holds"],
        retest_result="guarded control clean" if control_ok else "not retested against a control",
        report_status="not-prepared",
        submission_status="not-submitted",
        review_independence=ReviewIndependence.UNRECORDED.value,
        authorizations=[config.scope_reference] if config.scope_reference else [],
    )


def run_pipeline(config: PipelineConfig) -> PipelineResult:
    """Run the loop. Expected gaps are statuses, not exceptions."""
    result = PipelineResult(address=config.address.lower(), chain_id=config.chain_id)

    # 1. Attest ---------------------------------------------------------- #
    att = attest(config.chain_id, config.address, client=config.client)
    _stage(result, "attest", att.status,
           f"Sourcify status {att.status} for {config.address.lower()}",
           att.to_dict())
    if not att.verified:
        result.status = "NOT_VERIFIED"
        result.reasons = [att.reason or att.status]
        return result

    contract = _contract_for(att)
    if contract is None:
        result.status = "UNMODELLED"
        result.reasons = ["the verified bundle has no recoverable contract surface"]
        _stage(result, "model", "UNMODELLED", result.reasons[0])
        return result

    runtime_code: Optional[bytes] = None
    if config.rpc:
        from .deployed import verify_contract
        deployment = verify_contract(config.address, config.rpc, at_block=config.block)
        result.deployment = deployment.to_dict()
        _stage(result, "deploy", "VERIFIED" if deployment.verified else "UNAVAILABLE",
               f"deployed runtime {deployment.code_size} bytes at block "
               f"{deployment.block_number}", deployment.to_dict())
        if deployment.verified and deployment.code:
            runtime_code = bytes.fromhex(deployment.code[2:])
        else:
            result.reasons.append("deployed runtime was not read; source binding is unproven")

    repository = config.repository or f"sourcify:{config.chain_id}:{config.address.lower()}"
    commit = config.commit or (att.bundle.fingerprint() if att.bundle is not None else "")
    identity = ExecutionTarget(name=f"ingest:{contract.name}",
                               repository=repository, commit=commit)
    result.target = identity.name
    result.identity = identity.to_dict()

    # 2. Model and certify ----------------------------------------------- #
    try:
        model = _build(config, att, identity, client=config.client,
                       runtime_code=runtime_code)
    except CompatibilityError as exc:
        result.status = "BLOCKED"
        result.reasons = [str(exc)]
        _stage(result, "model", "BLOCKED", str(exc))
        return result
    except Exception as exc:  # noqa: BLE001 -- report a build failure honestly
        result.status = "ERROR"
        result.reasons = [f"{type(exc).__name__}: {exc}"]
        _stage(result, "model", "ERROR", result.reasons[0])
        return result

    result.model = model.to_dict()
    _stage(result, "model", model.status,
           f"{model.contract or contract.name}: status {model.status}",
           {"contract": model.contract, "reasons": list(model.reasons),
            "source_bound": model.source_bound})
    if model.status != "CERTIFIED" or model.target is None:
        result.status = model.status
        result.reasons = list(model.reasons)
        if model.status == "NO_VIOLATION":
            result.reasons = list(model.reasons) or [
                f"no violation within depth {config.max_depth}; this is a bound, not safety"]
        return result

    certificate = dict(model.certificate)
    invariant_id = str(certificate.get("invariant_id", ""))
    witness = certificate.get("witness") or []
    steps = [AttackStep(**s) for s in witness]
    if not invariant_id or not steps:
        result.status = "ERROR"
        result.reasons = ["the certifier returned a proof without a witness"]
        _stage(result, "certify", "ERROR", result.reasons[0])
        return result
    result.invariant_id = invariant_id
    result.certificate = certificate
    _stage(result, "certify", "CERTIFIED",
           f"{invariant_id}: {len(steps)} step(s), reproducible={certificate.get('reproducible')}",
           certificate)

    # 3. Price ----------------------------------------------------------- #
    try:
        account = analyse(model.target, steps, invariant_id=invariant_id)
        result.economic = account.to_dict()
        _stage(result, "price", "PRICED" if account.financial_impact_established else "NO_IMPACT",
               (f"attacker profit {account.attacker_profit}, victim loss {account.victim_loss}, "
                f"value created {account.value_created}")
               if account.financial_impact_established else
               "state changed but no tracked value movement",
               account.to_dict())
    except Exception as exc:  # noqa: BLE001 -- a pricing failure is not a finding
        result.economic = {"error": f"{type(exc).__name__}: {exc}"}
        _stage(result, "price", "ERROR", result.economic["error"])

    # 3a. Invariant-strength audit ---------------------------------------- #
    if config.run_mutation_audit and model.target is not None:
        from .assurance.mutation import audit_mutations
        audit = audit_mutations(model.target, classes=config.mutation_classes,
                                max_depth=min(config.max_depth, 3))
        result.mutation = audit.to_dict()
        _stage(result, "mutate",
               "TRUSTWORTHY" if audit.trustworthy else "WEAK",
               ("every mutation was caught" if audit.trustworthy
                else f"{len(audit.weak)} mutation(s) survived; the clean result is weak evidence"),
               audit.to_dict())
    elif config.run_mutation_audit:
        _stage(result, "mutate", "SKIPPED", "no synthesized target to mutate")

    # 3b. Source-level Foundry PoC ---------------------------------------- #
    if config.run_poc:
        report = model.report
        candidate = render_source_poc(
            source_files(att), model.contract or contract.name,
            report.path if report is not None else "", steps, invariant_id,
            constructor_args=config.constructor_args,
            deployed_address=config.address if config.rpc else "",
            proxy=config.proxy,
        )
        if not candidate.rendered:
            result.poc = candidate.to_dict()
            _stage(result, "poc", candidate.status, candidate.reason,
                   candidate.to_dict())
        else:
            outcome = execute_source_poc(
                candidate, compatibility=config.compatibility,
                target_component=identity.name, repository=identity.repository,
                commit=identity.commit, timeout=config.poc_timeout,
                runner=getattr(config, "poc_runner", None),
                fork_url=config.rpc, fork_block=config.block,
            )
            result.poc = outcome.as_dict()
            _stage(result, "poc", outcome.status, outcome.detail,
                   outcome.as_dict())
    else:
        _stage(result, "poc", "SKIPPED", "run_poc is disabled")

    # 4. Independent verification ---------------------------------------- #
    control_model: Optional[VerifiedModel] = None
    control_reason = ""
    if config.control_address:
        control_att = attest(config.chain_id, config.control_address,
                             client=config.control_client or config.client)
        control_contract = _contract_for(control_att) if control_att.verified else None
        if control_contract is None:
            control_reason = (f"control {config.control_address.lower()} is not a verified, "
                              "modelled contract")
        else:
            control_runtime: Optional[bytes] = None
            if config.rpc:
                from .deployed import verify_contract
                control_dep = verify_contract(config.control_address, config.rpc,
                                              at_block=config.block)
                if control_dep.verified and control_dep.code:
                    control_runtime = bytes.fromhex(control_dep.code[2:])
            control_identity = ExecutionTarget(
                name=f"ingest:{control_contract.name}",
                repository=repository, commit=commit)
            control_model, control_reason = _build_control(
                config, control_att, control_identity, runtime_code=control_runtime)

    control_factory = None
    if control_model is not None and control_model.target is not None:
        control_invariants = {i.inv_id for i in control_model.target.invariants()}
        if invariant_id in control_invariants:
            control_factory = control_model.target.fresh_instance
        else:
            control_reason = (f"control model does not declare {invariant_id}; "
                              "it cannot discriminate this violation")
    if control_reason:
        result.reasons.append(control_reason)

    verifier = IndependentSequenceVerifier(
        model.target.fresh_instance,
        VerifyConfig(
            control_factory=control_factory,
            in_scope=config.in_scope,
            scope_reference=config.scope_reference,
            authorization_gate_passed=config.authorization_gate_passed,
        ),
    )
    violation = Violation(
        invariant_id=invariant_id, sequence=steps, minimal_sequence=steps,
        seed=0, actor_roles=sorted({s.actor for s in steps}),
        observed=(certificate.get("trace") or [{}])[-1].get("state", {}),
        reachable_by_attacker=True,
    )
    try:
        verified = verifier.verify(violation, preconditions_satisfiable=True)
        result.verification = verified.to_dict()
        _stage(result, "verify", verified.disposition,
               "; ".join(verified.reasons) or verified.disposition,
               verified.to_dict())
    except Exception as exc:  # noqa: BLE001 -- a verifier crash is not a pass
        result.verification = {"disposition": "VERIFY_ERROR",
                               "reasons": [f"{type(exc).__name__}: {exc}"]}
        _stage(result, "verify", "ERROR", result.verification["reasons"][0])
        result.status = "CERTIFIED_LEAD"
        return result

    disposition = result.verification.get("disposition", "")
    if disposition == "INDEPENDENTLY_VERIFIED":
        result.status = "VERIFIED"
    elif disposition == "REPRODUCED":
        result.status = "REPRODUCED"
    else:
        result.status = "CERTIFIED_LEAD"
        result.reasons.extend(result.verification.get("reasons", []))
        _stage(result, "finding", "SKIPPED",
               f"verifier disposition {disposition}: no finding written")
        return result

    # 5. Evidence and finding -------------------------------------------- #
    store = EvidenceStore(config.evidence_root)
    evidence = store.put_json(
        {
            "pipeline": result.to_dict(),
            "attestation": att.to_dict(),
            "deployment": result.deployment,
            "binding": model.binding,
            "certificate": certificate,
            "poc": result.poc,
            "mutation": result.mutation,
            "economic": result.economic,
            "verification": result.verification,
            "identity": identity.to_dict(),
        },
        kind="pipeline-reproduction",
        description=f"{invariant_id} at {config.address.lower()} on chain {config.chain_id}",
        command=f"blackheart pipeline --chain-id {config.chain_id} --address {config.address.lower()}",
        metadata={"chain_id": config.chain_id, "address": config.address.lower(),
                  "invariant_id": invariant_id},
    )
    evidence_ids = [evidence.evidence_id]
    _stage(result, "evidence", "STORED", evidence.evidence_id,
           {"evidence_id": evidence.evidence_id, "sha256": evidence.sha256})

    if not config.write_finding:
        _stage(result, "finding", "SKIPPED", "write_finding is disabled")
        return result

    record = _make_record(config, model, steps, invariant_id, certificate,
                          result.economic, result.verification, evidence_ids, identity,
                          poc=result.poc)
    if not (disposition == "INDEPENDENTLY_VERIFIED" and record.confirm()):
        record.status = FindingVerdict.STRONGLY_SUPPORTED.value
    repo = FindingRepository(config.findings_root)
    repo.save(record)
    result.finding_id = record.finding_id
    result.finding_status = record.status
    _stage(result, "finding", record.status,
           f"{record.finding_id} recorded as {record.status}",
           {"finding_id": record.finding_id, "status": record.status,
            "evidence_ids": evidence_ids})

    if config.write_report:
        report_path = (Path(config.reports_root) / f"{record.finding_id}.md").resolve()
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(repo.export_markdown(record), encoding="utf-8")
        result.report_path = str(report_path)
    return result
