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
import copy
import json
import os
import re
import time
from contextlib import contextmanager
from dataclasses import dataclass, field, replace as _replace

from . import store_paths
import tempfile
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

from .evidence import EvidenceStore
from .findings import FindingRecord, FindingRepository, FindingVerdict
from .ingest.solidity import (implementation_score, is_harness_path,
                              scan_source, tree_registry)
from .ingest.synthesize import apply_seed, resolve_imports, synthesize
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

    chain_id: int = 0
    address: str = ""
    #: A local source file or tree. When set, the pipeline runs source-only:
    #: no attestation, no deployment claim, and no human-authored hypothesis.
    source_path: str = ""
    contract_name: str = ""
    #: Compose every recovered contract into one protocol target instead of
    #: modelling a single contract. Inferred links are source-level unless a
    #: compiler call graph is supplied separately.
    protocol: bool = False
    protocol_infer_links: bool = True
    #: How many contracts the composition may enter. The certifier enumerates
    #: sequences over every composed operation, so a wider closure buys
    #: coverage at a super-linear search cost; the cap is named in the report
    #: and a call into a dropped contract is a gap, never a no-op.
    protocol_max_contracts: int = 16
    #: When a per-contract sweep finds nothing on a tree with several
    #: contracts, compose them once and search the composed model. A relation
    #: that spans two contracts -- a factory's child, a token a bank holds, a
    #: callback into the caller -- cannot exist in a per-contract model, so a
    #: sweep alone is blind to it. Bounded by ``compose_budget``; a composition
    #: that overruns is reported with its bound, never as a clean tree.
    compose_on_miss: bool = True
    compose_budget: float = 180.0
    #: Use a solc AST instead of the lexer when a surface is available.
    ast_path: str = ""
    compiler_ast: bool = False
    #: A contract's own solc standard-JSON build input. When set, the model's
    #: surface *is* that build: the input's source list and settings are used
    #: verbatim, so the run models exactly what was deployed rather than a
    #: checkout and a guessed setting set.
    solc_input: str = ""
    #: Explicit compiler binary for ``compiler_ast`` (forge, solc or a path).
    compiler: str = ""
    #: Project root used to discover foundry.toml / remappings / libs. Empty
    #: means walk up from the source to the nearest project manifest.
    project_root: str = ""
    include_paths: tuple[str, ...] = ()
    remappings: tuple[str, ...] = ()
    control_address: str = ""
    control_source: str = ""
    #: Derive the guarded twin from a proven patch when no control was supplied.
    derive_control: bool = False
    control_contract: str = ""
    #: Look for a guarded twin in the target's own tree when no control was
    #: supplied. Discovery only selects a genuinely different implementation of the
    #: same interface; when there is none the record names the gap.
    auto_control: bool = True
    #: Derive the minimal control a witness implies (``blackheart/patch.py``):
    #: the missing guard, proven by the same witness breaking the target and
    #: being rejected by the patched copy. A violation no guard can control is
    #: recorded ``NOT_APPLICABLE`` with its reason, never masked.
    patch: bool = False
    max_depth: int = 4
    #: Depth the symbolic (BMC) escalation solves at when the enumeration
    #: truncates. Deeper than ``max_depth`` on purpose: the enumeration is
    #: ``branching ** depth`` and cannot reach an ordered lifecycle, while the
    #: solver walks paths. A bounded miss there is TRUNCATED, never clean.
    bmc_depth: int = 14
    #: Ask the solver even when the enumeration *completed*, as long as it
    #: completed shallower than ``bmc_depth``. A complete depth-6 enumeration is
    #: a bounded negative, and an ordered lifecycle that needs twelve steps is
    #: exactly what it cannot see; the solver can. ``--no-bmc-complete`` turns
    #: this off when only a truncation should escalate.
    bmc_complete: bool = True
    #: Wall-clock seconds the solver may spend. A clocked search is truncated by
    #: its own clock and says so, so a large model cannot stall the run.
    bmc_time_budget: float = 20.0
    #: Hard cap on sequences the bounded-exhaustive certifier may execute. A
    #: deeper bound needs a larger cap or it truncates and reports INCONCLUSIVE;
    #: the default matches the certifier so a direct caller is unchanged.
    certify_max_sequences: int = 200_000
    #: The enumeration's *work* bound. Each sequence applies one alphabet
    #: symbol per step, so ``certify_max_sequences`` is scaled down until
    #: ``sequences * alphabet`` fits under this cap. A composed protocol with a
    #: ~450-symbol alphabet is otherwise stopped at a few thousand sequences;
    #: raise the cap together with the sequence budget to search it deeper.
    max_applications: int = 4_000_000
    #: Cap on distinct states the certifier may hold. The frontier deep-copies
    #: every new state, so a wide composition exhausts memory before the sequence
    #: cap and the run would die without a verdict; reaching this bound is a
    #: truncation with its reason named, never a clean result.
    certify_max_states: int = 60_000
    #: Run the scanner's lead rules over the source and carry the leads into the
    #: result. ``ingest`` reports them; the pipeline must not drop them, so a
    #: bounded negative is qualified by the leads the model did not certify.
    scan_leads: bool = True
    #: Run the exact-rational differential over the tree's conversion-shaped
    #: functions (``blackheart math``). The class it reaches is a numerics-defined
    #: invariant -- a conversion that rounds in the wrong direction -- which no
    #: search over operations can express. A witness is a lead, never a verdict.
    math: bool = False
    #: Inputs the differential sweeps per function (the grid is declared or
    #: derived from the source; a larger grid is a wider sweep, not a proof).
    math_budget: int = 4_000
    #: Provision the stack's verified toolchain before the run. ``provision`` plans
    #: it (and records the plan); ``install_tools`` also installs the missing ones
    #: through the pinned installers (a supply-chain action, so it is explicit).
    provision: bool = False
    install_tools: bool = False
    #: Install what the detected stack needs without being asked. ``None`` follows
    #: ``BLACKHEART_AUTO_INSTALL`` (on by default): a missing binary is a setup
    #: fact, and a run that stops to report it makes the operator finish the
    #: job. ``False`` is the old fail-closed behaviour; a tool no recipe can
    #: provide still ends up named as a gap, never silently absent.
    auto_install: Optional[bool] = None
    #: Record the model-depth backlog (``ingest.model_gap``): the statements the
    #: model could not read, ranked by the bug classes they blind.
    model_gaps: bool = False
    #: Hand every model gap to the reader that covers it, install that reader if
    #: it is missing, run it, and continue. On by default: a run that cannot read
    #: a construct should not stop at "unmodelled". Engines run only under a
    #: compatibility record; without one the plan is still recorded, with the
    #: remedy and the command that binds the record.
    auto_escalate: bool = True
    #: Wall-clock cap in seconds for a source run (0 = none). When it expires the
    #: run stops between contracts and reports INCOMPLETE with the budget as its
    #: reason; it never returns NO_VIOLATION for work it did not do.
    time_budget: float = 0.0
    #: Escalate a bounded negative to failure-directed *planning*
    #: (:func:`blackheart.discovery.certify.certify_planned`): plan backwards
    #: from each operation's refused guard instead of enumerating forwards. It is
    #: opt-in because it spends a per-attempt cost on the whole model, and it is
    #: the only strategy that reaches a deep, ordered lifecycle inside a budget.
    plan: bool = False
    plan_depth: int = 6
    plan_attempts: int = 20_000
    plan_time_budget: float = 0.0
    #: Operations the plan ends on. Empty plans from every modelled operation.
    plan_goals: tuple[str, ...] = ()
    #: Condition the certifier with an adversary profile (``opportunist`` /
    #: ``organized`` / ``state-grade``). The profile derives the search depth and,
    #: for a one-transaction actor, restricts the alphabet to that actor's own
    #: operations. Empty leaves the search unconditioned (the pre-existing path).
    profile: str = ""
    #: The actor the profile represents. Empty auto-detects it (``attacker`` if the
    #: model has one, else its sole actor).
    actor: str = ""
    #: A declared initial deployment state, merged on every reset. It is an
    #: explicit assumption about a configured deployment, never a guessed value.
    seed: dict = field(default_factory=dict)
    #: Invariants the caller declares against a named contract's sub-state.
    extra_invariants: tuple[Any, ...] = ()
    #: Falsify the target's claims before believing anything about it. When set,
    #: an UNTESTED belief refuses the run (status UNFALSIFIED, exit 2).
    require_belief: bool = False
    belief_language: str = "auto"
    #: Identity the compatibility record is bound to. Empty repository/commit
    #: default to the Sourcify source identity, which the result prints.
    repository: str = ""
    commit: str = ""
    findings_root: str = field(default_factory=store_paths.findings_root)
    evidence_root: str = field(default_factory=store_paths.evidence_root)
    reports_root: str = field(default_factory=store_paths.reports_root)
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
    #: Test/injection seam: a runtime to bind and the recompiler that should
    #: reproduce it. Production uses ``rpc``; this exists so a caller that
    #: already fetched the runtime does not need a second network read.
    runtime_code: Optional[bytes] = None
    recompile: Optional[Callable[[dict[str, str], str], bytes]] = None
    #: Render and run the certificate as a source-level Foundry test. A PoC that
    #: cannot be rendered is reported, never invented.
    run_poc: bool = False
    #: The operator's impact assessment (low|medium|high|critical). It is
    #: recorded on the finding so a report states it; whether the program pays
    #: it is decided by the program's own table, never by this value.
    severity: str = ""
    poc_timeout: int = 600
    #: Strict verification: INDEPENDENTLY_VERIFIED requires a distinct engine.
    #: A passing Foundry PoC supplies ``foundry``; without one the honest
    #: disposition is REPRODUCED, never a confirmation.
    require_independent_engine: bool = False
    producer_engine: str = "bounded-exhaustive"
    verifier_engine: str = ""
    run_mutation_audit: bool = False
    mutation_classes: tuple[str, ...] = ()
    #: Add SSA-lite whole-program taint flows to the source run. This is a lead
    #: stage, never a finding and never a substitute for the certifier.
    dataflow: bool = False
    #: Fund the unprivileged actor with unlimited temporary capital, repaid in
    #: the same bundle, and search its own atomic bundles. This is the class a
    #: capital-free search cannot see: revenue bounded by the protocol's
    #: liquidity rather than by the attacker's wallet.
    flash: bool = False
    #: Add manipulation-ideation leads (how the protocol can be made to release
    #: value) to the source run. A lead stage, never a finding.
    manipulation: bool = False
    #: Add financial-model leads (an asset valued two ways, a mechanism that
    #: moves the price it settles at) to the source run, each naming the numbers
    #: a ``financial stress`` run needs. A lead stage, never a finding.
    financial: bool = False
    #: Add relation leads (a property the target's own state algebra breaks
    #: that no declared invariant covers) to the source run. With
    #: ``unnamed_execute`` the witness is replayed on the real source and
    #: ``BOUND`` requires the guarded twin to reject it. A lead, never a finding.
    unnamed: bool = False
    unnamed_execute: bool = False
    #: Constructor arguments and a proxy deployment for the source PoC.
    constructor_args: list = field(default_factory=list)
    proxy: bool = False
    #: An optional declarative reproduction spec to run on a fork as part of the
    #: loop. It is recorded as evidence; it does not change the model verdict.
    fork_repro_spec: str = ""
    fork_repro_rpc: str = ""
    fork_repro_block: Optional[int] = None
    #: Languages the operator explicitly allows to remain unscanned. This is a
    #: recorded partial exception, never a coverage claim.
    allow_unscanned: tuple[str, ...] = ()
    #: Injected for tests and for callers that already hold a record.
    compatibility: Any = None
    #: Optional PoC runner override (a callable ``(cmd, cwd, timeout)``); the
    #: pipeline never guesses a command line, so an absent runner is BLOCKED.
    poc_runner: Any = None
    client: Any = None
    control_client: Any = None

    def to_dict(self) -> dict:
        return {
            "chain_id": self.chain_id,
            "address": self.address.lower(),
            "source_path": self.source_path,
            "contract": self.contract_name,
            "protocol": self.protocol,
            "protocol_infer_links": self.protocol_infer_links,
            "protocol_max_contracts": self.protocol_max_contracts,
            "ast_path": self.ast_path,
            "compiler_ast": self.compiler_ast,
            "compiler": self.compiler,
            "project_root": self.project_root,
            "include_paths": list(self.include_paths),
            "remappings": list(self.remappings),
            "control_source": self.control_source,
            "control_contract": self.control_contract,
            "auto_control": self.auto_control,
            "patch": self.patch,
            "control_address": self.control_address.lower(),
            "max_depth": self.max_depth,
            "time_budget": self.time_budget,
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
            "severity": self.severity,
            "require_independent_engine": self.require_independent_engine,
            "producer_engine": self.producer_engine,
            "verifier_engine": self.verifier_engine,
            "run_mutation_audit": self.run_mutation_audit,
            "mutation_classes": list(self.mutation_classes),
            "dataflow": self.dataflow,
            "manipulation": self.manipulation,
            "flash": self.flash,
            "financial": self.financial,
            "unnamed": self.unnamed,
            "unnamed_execute": self.unnamed_execute,
            "constructor_args": list(self.constructor_args),
            "proxy": self.proxy,
            "fork_repro_spec": self.fork_repro_spec,
            "fork_repro_rpc": bool(self.fork_repro_rpc),
            "fork_repro_block": self.fork_repro_block,
            "allow_unscanned": list(self.allow_unscanned),
        }


def _unmet_checks(verification: dict) -> list[str]:
    """The verifier checks that did not pass, named with their own detail."""
    checks = (verification or {}).get("checks") or {}
    return [f"{name}: {check.get('detail') or 'did not pass'}"
            for name, check in checks.items()
            if isinstance(check, dict) and check.get("passed") is not True]


@dataclass
class PipelineResult:
    """The whole loop, with the one honest status a caller can gate on."""

    address: str
    chain_id: int
    status: str = "ERROR"
    target: str = ""
    invariant_id: str = ""
    model: Optional[dict] = None
    #: The adversary conditioning applied to the certifier, when ``profile`` was set.
    conditioning: dict = field(default_factory=dict)
    deployment: dict = field(default_factory=dict)
    certificate: dict = field(default_factory=dict)
    source_trace: list[dict] = field(default_factory=list)
    dataflow: dict = field(default_factory=dict)
    manipulation: dict = field(default_factory=dict)
    flash: dict = field(default_factory=dict)
    financial: dict = field(default_factory=dict)
    #: The relation engine's report (``relations.unnamed``) when ``unnamed``
    #: was set. A relation is a lead about the model, never a finding.
    relations: dict = field(default_factory=dict)
    #: Scanner leads (``CandidateFlag.as_dict()``) the model search did not certify.
    leads: list[dict] = field(default_factory=list)
    #: The exact-rational differential (``blackheart math``) over the tree's
    #: conversion-shaped functions: a numeric witness, or the bound it swept.
    math: dict = field(default_factory=dict)
    #: The stack's provision plan when ``provision`` was set.
    provision: dict = field(default_factory=dict)
    #: The model-depth backlog when ``model_gaps`` was set.
    model_gaps: dict = field(default_factory=dict)
    #: The escalation plan for every unmodelled construct (remedy, availability).
    escalation: dict = field(default_factory=dict)
    belief: dict = field(default_factory=dict)
    poc: dict = field(default_factory=dict)
    poc_control: dict = field(default_factory=dict)
    #: A declarative reproduction run on a fork, when a spec was supplied.
    fork_repro: dict = field(default_factory=dict)
    mutation: dict = field(default_factory=dict)
    #: The control-discovery outcome (``assurance.control.AutoControl``).
    auto_control: dict = field(default_factory=dict)
    #: The derived control (``patch.control_for``) when ``--patch`` was asked.
    patch: dict = field(default_factory=dict)
    #: The failure-directed plan when ``plan`` was asked (a candidate, proven or
    #: not by the certificate it produced).
    plan: dict = field(default_factory=dict)
    #: The symbolic (BMC) escalation attempted when the enumeration truncated.
    bmc: dict = field(default_factory=dict)
    economic: dict = field(default_factory=dict)
    verification: dict = field(default_factory=dict)
    finding_id: str = ""
    finding_status: str = ""
    report_path: str = ""
    stages: list[PipelineStage] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    identity: dict = field(default_factory=dict)
    #: Language-level coverage (``ingest.assess_coverage``).
    coverage: dict = field(default_factory=dict)
    #: Statement/model-level coverage for the executable model.
    model_coverage: dict = field(default_factory=dict)
    #: External engines (Echidna/Medusa/Halmos) run as a gated lead stage.
    external_engines: dict = field(default_factory=dict)

    @property
    def confirmed(self) -> bool:
        return (self.status == "VERIFIED"
                and self.finding_status == FindingVerdict.CONFIRMED.value)

    def _completeness_report(self, search: object = None):
        """The universal completeness report for this run."""
        from .completeness import assess

        has_language = bool(self.coverage)
        return assess(
            subject=f"pipeline:{self.address}",
            core=("language", "model") if has_language else ("model",),
            language=self.coverage or None,
            model=self.model_coverage or None,
            search=search if search is not None else (self.certificate or None),
        )

    @property
    def completeness(self) -> dict:
        return self._completeness_report().to_dict()

    @property
    def residual(self) -> dict:
        """What the run could not see, and the ranked actions that would close it.

        One reader serves every engine (`pursuit.residual_for`), so a pipeline that
        stops short of CONFIRMED says *which* gap stopped it -- a model gap, an
        absent control, an unbound deployment -- instead of leaving the operator to
        infer it from a status word.
        """
        if self.confirmed:
            return {}
        from .pursuit import residual_for

        return residual_for({
            "status": self.status,
            "target": self.target,
            "invariant_id": self.invariant_id,
            "model_coverage": self.model_coverage,
            "belief": self.belief,
            "plan": self.plan,
            "verification": self.verification,
            "deployment": self.deployment,
            "poc_control": self.poc_control,
            "certificate": self.certificate,
        }).to_dict()

    def verdict_line(self) -> str:
        if self.status == "VERIFIED":
            acct = self.economic
            line = (f"VERIFIED: {self.invariant_id} reproduced independently in a fresh "
                    f"model and controlled at {self.target}")
            if acct.get("financial_impact_established"):
                line += "; " + _impact_line(acct)
            if self.finding_id:
                line += f". Finding {self.finding_id} ({self.finding_status})."
            return line
        if self.status == "REPRODUCED":
            unmet = _unmet_checks(self.verification)
            return (f"REPRODUCED, NOT CONFIRMED: {self.invariant_id} reproduced in a "
                    f"fresh model, but " + "; ".join(self.reasons or unmet or
                    ["the verifier did not establish it"]) +
                    ". This is a strong lead, not a confirmed vulnerability.")
        if self.status == "CERTIFIED_LEAD":
            return (f"CERTIFIED LEAD: {self.invariant_id} has a reproducible model "
                    f"witness, but the independent verifier did not establish it "
                    f"({self.verification.get('disposition', 'no disposition')}). "
                    "No finding was written.")
        if self.status == "NO_VIOLATION":
            line = ("NO VIOLATION within the model bound. This is a bounded negative, "
                    "not a proof of safety; unmodelled statements and longer "
                    "sequences are outside it.")
            if self.leads:
                rules = sorted({str(lead.get("rule") or "lead") for lead in self.leads})
                shown = ", ".join(rules[:5]) + ("..." if len(rules) > 5 else "")
                line += (f" {len(self.leads)} scanner lead(s) remain uncertified by the "
                         f"model ({shown}); a bounded negative is not a clean target.")
            math_witnesses = len((self.math or {}).get("witnesses") or ())
            if math_witnesses:
                line += (f" {math_witnesses} numeric witness(es) from the "
                         "exact-rational differential remain uncertified by the "
                         "state model.")
            bounded = (self.relations or {}).get("bounded") or []
            if bounded:
                line += (f" {len(bounded)} relation(s) broke on the real source "
                         "with a rejecting control (BOUND); a relation is a lead, "
                         "not a finding.")
            return line
        if self.status == "BLOCKED":
            return "BLOCKED: " + "; ".join(self.reasons or ["the compatibility gate refused"])
        if self.status == "NOT_VERIFIED":
            return "NOT VERIFIED: " + "; ".join(self.reasons or ["no verified source"])
        if self.status == "UNMODELLED":
            return "UNMODELLED: " + "; ".join(self.reasons or ["no executable surface"])
        if self.status == "INCOMPLETE":
            reasons = "; ".join(self.reasons or ["reachable model gaps remain"])
            coverage = self.model_coverage or {}
            # Name the blocker that actually stopped the run: a complete model
            # with an untested belief is not a model-coverage failure.
            if coverage and not coverage.get("complete", True):
                return "INCOMPLETE MODEL COVERAGE: " + reasons
            return "INCOMPLETE: " + reasons
        return f"ERROR: {'; '.join(self.reasons) or 'the pipeline did not complete'}"

    def blind_spots(self):
        """The blind spots that qualify this result; a negative is never 'safe'."""
        from .limits import Ledger, caveat

        if self.confirmed:
            return Ledger(subject=f"pipeline:{self.address}")
        ledger = caveat(self.status)
        ledger.subject = f"pipeline:{self.address}"
        if not ledger.blind_spots:
            ledger.add_code("verdict:evidence-gate")
            ledger.add_code("verdict:scope-authorization")
        model_coverage = self.model_coverage or {}
        if model_coverage and not model_coverage.get("complete", True):
            ledger.add_code("synthesis:unmodelled-statement")
        return ledger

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
            "source_trace": list(self.source_trace),
            "dataflow": self.dataflow,
            "manipulation": self.manipulation,
            "flash": self.flash,
            "financial": self.financial,
            "relations": self.relations,
            "poc": self.poc,
            "poc_control": self.poc_control,
            "mutation": self.mutation,
            "auto_control": self.auto_control,
            "patch": self.patch,
            "bmc": self.bmc,
            "economic": self.economic,
            "verification": self.verification,
            "finding_id": self.finding_id,
            "finding_status": self.finding_status,
            "report_path": self.report_path,
            "stages": [s.to_dict() for s in self.stages],
            "reasons": list(self.reasons),
            "identity": dict(self.identity),
            "coverage": dict(self.coverage),
            "model_coverage": dict(self.model_coverage),
            "model_gaps": dict(self.model_gaps),
            "escalation": dict(self.escalation),
            "external_engines": dict(self.external_engines),
            "blind_spots": self.blind_spots().to_dict(),
            "completeness": self.completeness,
            "residual": self.residual,
            "verdict": self.verdict_line(),
        }


def _record_poc_source(result: PipelineResult, candidate: Any,
                       outcome: Any) -> None:
    """Keep the rendered test beside its outcome, so the evidence is runnable.

    An outcome that says PASS without the test is a claim, not a reproduction.
    The rendered ``.t.sol`` and the source files it imports travel with the
    result, so the evidence store holds a PoC a reviewer can run unchanged.
    """
    payload = outcome.as_dict()
    if candidate.rendered:
        payload["solidity"] = candidate.solidity
        payload["sources"] = dict(candidate.sources)
        payload["run_command"] = "forge test --match-test " + candidate.test_name
    result.poc = payload


def _apply_math_verdict(result: PipelineResult,
                        config: PipelineConfig) -> PipelineResult:
    """A numeric witness outranks a clean or model-gap verdict -- as a lead.

    The differential reads the arithmetic directly, so it does not depend on the
    state model the search could not complete. It never outranks ``BLOCKED`` (a
    precondition the gate refused) and it never becomes a finding: a numeric
    witness is a reproducible disagreement with the exact maths, not a priced
    exploit.
    """
    witnesses = (result.math or {}).get("witnesses") or ()
    if not witnesses or result.status not in (
            "NO_VIOLATION", "INCOMPLETE", "UNMODELLED"):
        return result
    first = witnesses[0]
    result.status = "CERTIFIED_LEAD"
    result.invariant_id = f"math:{first.get('invariant', 'rounding')}"
    result.reasons = [
        (f"the exact-rational differential broke {first.get('invariant')} in "
         f"{first.get('function')} at {first.get('file')}:{first.get('line')} "
         f"with {first.get('params')} -> {first.get('integer')} against exact "
         f"{first.get('exact')} ({first.get('authority')})"),
        (f"{len(witnesses)} numeric witness(es); a numeric witness is a lead, not "
         f"a reproduced exploit"),
    ]
    return result


def _math_rule(kind: str) -> str:
    """The lead class a numeric witness belongs to."""
    return {"rounding": "math-rounding-direction",
            "fixed-point": "math-solver-convergence",
            "bound": "math-solver-root",
            }.get(kind, "math-numeric-invariant")


def _run_math_stage(result: PipelineResult, config: PipelineConfig) -> None:
    """The exact-rational differential over each conversion-shaped function.

    A conversion that rounds in the wrong direction is a defect of the
    arithmetic, and the state machine cannot express it: the invariant is a
    property of the numbers. The invariant is derived from the function's name
    and shape (the ERC-4626 rounding table), the reference is the plain ratio,
    and every witness names the input that breaks it. A witness is a lead -- the
    integer result disagrees with the exact maths in the unsafe direction -- and
    it never upgrades the run's verdict.
    """
    from .mathref import run_math
    from .mathref.derive import (
        ROUNDING_AUTHORITY, ROUNDING_BY_FUNCTION, SOLVER_NAMES, derived_for,
    )
    from .mathref.source import extract_function

    witnesses: list[dict] = []
    swept: list[dict] = []
    unmodelled: list[str] = []
    root = Path(config.source_path).expanduser()
    base = root.parent if root.is_file() else root
    for name, text in _read_source_files(config.source_path).items():
        if not name.endswith(".sol"):
            continue
        path = base / name
        try:
            from .ingest.solidity import scan_source

            surfaces = scan_source(text, str(path))
        except OSError:
            continue
        for surface in surfaces:
            for function in surface.functions:
                lowered = function.name.lower()
                # A conversion's rounding direction, or a solver's own definition
                # -- the two numeric classes a name and a shape can carry.
                if (lowered not in ROUNDING_BY_FUNCTION
                        and not any(token in lowered for token in SOLVER_NAMES)):
                    continue
                model = extract_function(str(path), function.name,
                                         contract=surface.name)
                if model.model is None:
                    unmodelled.append(f"{path}:{function.line} {surface.name}."
                                      f"{function.name}: {model.reason}")
                    continue
                invariants = derived_for(function.name, model.model)
                if not invariants:
                    continue
                outcome = run_math(model.model, budget=config.math_budget,
                                   invariants=invariants)
                swept.append({"function": f"{surface.name}.{function.name}",
                              "line": function.line, "verdict": outcome.verdict,
                              "checked": outcome.checked,
                              "invariant": ", ".join(i.inv_id for i in invariants)})
                for witness in outcome.witnesses:
                    invariant = next((i for i in invariants
                                      if i.inv_id == witness.inv_id), invariants[0])
                    witnesses.append({
                        "rule": _math_rule(invariant.kind),
                        "file": str(path), "line": function.line,
                        "function": f"{surface.name}.{function.name}",
                        "invariant": witness.inv_id,
                        "title": witness.title,
                        "attribution": witness.attribution,
                        "params": dict(witness.params),
                        "integer": witness.int_value,
                        "exact": str(witness.exact_value),
                        "reference": invariant.other,
                        "detail": witness.detail,
                        "authority": ROUNDING_AUTHORITY,
                    })
    result.math = {"authority": ROUNDING_AUTHORITY, "witnesses": witnesses,
                   "swept": swept, "unmodelled": unmodelled}
    if witnesses:
        status = "WITNESS"
        summary = (f"{len(witnesses)} numeric witness(es) across "
                   f"{len({w['function'] for w in witnesses})} function(s): the "
                   "integer result breaks the direction or the definition the "
                   "function's own name declares")
    elif swept:
        status = "NO_WITNESS"
        summary = (f"{sum(s['checked'] for s in swept)} input(s) swept across "
                   f"{len(swept)} numeric function(s); every derived invariant "
                   "held (a bounded sweep, not a proof)")
    elif unmodelled:
        status = "UNMODELLED"
        summary = f"{len(unmodelled)} numeric function(s) could not be read"
    else:
        status = "SKIPPED"
        summary = "no conversion- or solver-shaped function in the tree"
    _stage(result, "math", status, summary, result.math)


def _stage(result: PipelineResult, stage: str, status: str,
           summary: str, detail: Optional[dict] = None) -> None:
    result.stages.append(PipelineStage(stage, status, summary, detail or {}))


def _no_invariant(target: Any) -> str:
    """The reason a target with no declared invariant is not a clean result.

    A search proves nothing when the model states no claim: "no violation" over
    an empty invariant set is vacuous, and reporting it is how a real bug in an
    unmodelled ledger reads as safety.
    """
    if tuple(target.invariants()):
        return ""
    return ("no invariant was derived for this target, so the search had nothing "
            "to falsify; an empty invariant set is not a clean result")


def _model_never_moved(target: Any, attempts: int = 4) -> str:
    """The reason a clean search over an inert model is not a clean result.

    Every verdict here is a property of the *model*, so a model whose
    state-changing operations can never apply certifies nothing: each attempt
    reverts or writes where no invariant reads. Euler's EToken is the case that
    exposed this -- its operations bind the storage pointer from ``CALLER()``,
    an assembly helper the model reads as an opaque scalar, so every
    state-changing call failed and the depth-2 search "found nothing".

    A legitimate revert is not inertness: an operation refused by one of its own
    guards was exercised, and its refusal is the modelled behaviour. Only a
    failure with no guard behind it -- a value the model could not produce --
    makes the clean search vacuous.
    """
    try:
        from .assurance.certify import build_alphabet
    except Exception:  # noqa: BLE001 -- an unavailable probe must not fake a verdict
        return ""
    try:
        alphabet = build_alphabet(target, attempts)
    except Exception:  # noqa: BLE001
        return ""
    writers = getattr(target, "state_changing_ops", None)
    if writers is not None:
        try:
            writers = writers()
        except Exception:  # noqa: BLE001
            writers = None
    candidates = [e for e in alphabet if writers is None or e.op in writers]
    if not candidates:
        return ""
    hits = getattr(target, "guard_hits", None)
    try:
        for entry in candidates:
            state = target.reset()
            before = target.snapshot(state)
            try:
                target.guard_hits = {}
                completed = target.step(state, entry.op, entry.actor,
                                        dict(entry.params))
                refused = any(False in seen for seen in
                              target.guard_hits.get(entry.op, {}).values())
            except Exception:  # noqa: BLE001 -- a raising attempt is a failure
                completed, refused = False, False
            if target.snapshot(state) != before:
                return ""
            if not completed and refused:
                return ""
    finally:
        target.guard_hits = hits
    reason = ("no state-changing operation in the model could apply: every "
              "attempt failed on a value the model could not produce or wrote "
              "where no invariant reads, so the clean search is a statement "
              "about the model, not about the target")
    last = getattr(target, "last_failure", None)
    if last:
        reason += f" (last failure: {last})"
    return reason


def _belief_blocks_clean(result: PipelineResult) -> bool:
    """A clean search is not a clean target while the belief is untested."""
    return not result.belief.get("tested", False)


def _run_fork_repro(config: PipelineConfig, result: PipelineResult) -> None:
    """Run a declarative reproduction on a fork as evidence, never a verdict."""
    if not config.fork_repro_spec:
        return
    from .repro import load_specs, run_case

    try:
        case = load_specs([config.fork_repro_spec])[0]
        outcome = run_case(
            case,
            compatibility=config.compatibility,
            repository=config.repository or "blackheart",
            commit=config.commit,
            rpc_url=config.fork_repro_rpc,
            block=config.fork_repro_block,
        )
        result.fork_repro = outcome.to_dict()
        _stage(result, "fork-repro", outcome.status, outcome.reason,
               outcome.to_dict())
    except Exception as exc:  # noqa: BLE001 - a bad spec is a recorded gap
        result.fork_repro = {"status": "ERROR",
                             "reason": f"{type(exc).__name__}: {exc}"}
        _stage(result, "fork-repro", "ERROR", result.fork_repro["reason"])


def _poc_sources_with_control(files: dict[str, str], surfaces: dict[str, Any],
                              control_source: str,
                              control_name: str) -> tuple[dict[str, str], dict[str, Any]]:
    """Bring a separately-supplied guarded twin into the PoC's source map.

    A twin read from its own file is absent from the target's ``files`` and
    ``surfaces``, so the rendered control test could never be produced and the
    record carried no control evidence. The PoC is where the twin's rejection is
    proven by execution, so the twin has to be part of what is rendered.
    """
    if not control_name or control_name in surfaces or not control_source:
        return files, surfaces
    twin_files = _read_source_files(control_source)
    if any(key in files for key in twin_files):
        # A derived control is the target's own file with one statement added,
        # so the two trees share a path. Re-key the twin under ``control/`` or
        # the merge would replace the target with its control and the PoC would
        # deploy the patched code twice.
        twin_files = {f"control/{key}": text for key, text in twin_files.items()}
    merged_files = {**files, **twin_files}
    merged = dict(surfaces)
    for twin in _source_contracts(twin_files):
        merged.setdefault(twin.name, twin)
    return merged_files, merged


#: The suffix ``patch.render_control`` appends to every declaration it copies.
_CONTROL_SUFFIX = __import__("re").compile(r"Control\b")


def _control_declares(control_ids, invariant_id: str, control_name: str) -> bool:
    """Whether the control declares the target's invariant, possibly renamed.

    A derived control is the target contract with one precondition added and a
    ``Control`` suffix on its name, so its invariant id carries the control's
    name as a prefix. The kind and subject after that prefix are what must
    match; a *different* contract in the control tree declaring the same shape
    is not the control, so the prefix has to be the control's own name.
    """
    if invariant_id in control_ids:
        return True
    for control_id in control_ids:
        if _CONTROL_SUFFIX.sub("", control_id) == invariant_id:
            return True
    return False


def _control_provenance(result: Any) -> str:
    """Say where the control came from: derived from a proof, or supplied."""
    for stage in result.stages:
        if getattr(stage, "stage", "") == "control-derived" and \
                getattr(stage, "status", "") == "RENDERED":
            return "derived from the proven patch"
    return "supplied explicitly"


def _patched_contract(target: Any, operation: str, contracts: tuple) -> Any:
    """The surface whose body a rendered patch lands in.

    A composed target names its operation ``Contract.function`` and keeps the
    body in that sub-target; a single-contract model names the function alone and
    keeps it in ``target.contract``. The tree's own surfaces are the fallback.
    """
    owner = operation.rpartition(".")[0]
    contract = getattr(target, "contract", None)
    if owner and getattr(contract, "name", "") != owner:
        sub = (getattr(target, "targets", None) or {}).get(owner)
        if getattr(sub, "contract", None) is not None:
            return sub.contract
    if contract is not None:
        return contract
    if owner:
        found = next((c for c in contracts if getattr(c, "name", "") == owner), None)
        if found is not None:
            return found
    return None


def _derive_control(result: Any, target: Any, contracts: tuple,
                    config: "PipelineConfig") -> bool:
    """Render a proven patch into a control tree and point the run at it.

    ``patch`` proves the witness is specific to a missing precondition; this
    turns that proof into the twin the PoC needs, so the chain runs without a
    supplied control. It only fires on ``PROVEN``: a patch that could not be
    proven is not a control, and a rendered one nobody proved would be a guess.
    """
    patch_stage = result.patch or {}
    if patch_stage.get("status") != "PROVEN" or not patch_stage.get("patch"):
        return False
    found = (result.auto_control or {}).get("status") == "FOUND"
    if found:
        # An independent implementation of the same interface is the stronger
        # control; a patch of the same code is the fallback when none exists.
        _stage(result, "control-derived", "SKIPPED",
               f"the tree carries a guarded twin "
               f"({(result.auto_control or {}).get('contract')!r}), which is the "
               "control this witness is verified against")
        return False
    if not config.source_path:
        return False
    from .patch import Patch, render_control

    fields = patch_stage["patch"]
    patch = Patch(strategy=fields.get("strategy", ""),
                  invariant=fields.get("invariant", ""),
                  operation=fields.get("operation", ""),
                  condition=fields.get("condition", ""),
                  detail=fields.get("detail", ""))
    contract = _patched_contract(target, patch.operation, contracts)
    if contract is None:
        reason = (f"the proven patch names {patch.operation!r}, which is not a "
                  "contract in this tree, so no control could be rendered")
        result.reasons.append(reason)
        _stage(result, "control-derived", "BLOCKED", reason)
        return False
    out_dir = Path(tempfile.mkdtemp(prefix="blackheart-control-")) / "tree"
    try:
        rendered = render_control(patch, contract,
                                  source_root=config.source_path,
                                  out_dir=out_dir)
    except Exception as exc:  # noqa: BLE001 - a derived control must not sink the run
        reason = (f"the proven patch could not be rendered as a control: "
                  f"{type(exc).__name__}: {exc}")
        result.reasons.append(reason)
        _stage(result, "control-derived", "BLOCKED", reason)
        return False
    config.control_source = str(out_dir)
    config.control_contract = rendered.control_contract
    _stage(result, "control", "DERIVED",
           f"{rendered.control_contract} is the target's own source with the "
           f"proven patch applied ({out_dir})")
    _stage(result, "control-derived", "RENDERED",
           f"{rendered.statement} at {Path(rendered.path).name}:{rendered.line} "
           f"in {rendered.control_contract} ({out_dir})",
           rendered.to_dict())
    return True


def _control_stage_detail(status: str, detail: str) -> str:
    """What a ``poc-control`` result means, in the words that say it.

    The control runs the same steps against the guarded twin with the same
    violation assertion, so the control *must fail*: its invariant holds and the
    assertion cannot. A bare ``FAIL`` reads as a problem when it is the best
    possible answer, so the stage says so.
    """
    if status == "FAIL":
        return ("the guarded control rejected the witness (its invariant held), so "
                "the PoC is specific to the vulnerable target")
    if status == "PASS":
        return ("the control also reproduced the witness: the invariant does not "
                "distinguish the target from the patched twin, so this is not "
                "specific to the vulnerability")
    return detail


def _verifier_engine(config: PipelineConfig, result: PipelineResult) -> str:
    """The engine that actually re-ran the witness, never an assumed one."""
    poc_status = (result.poc or {}).get("status")
    control_status = (result.poc_control or {}).get("status")
    if poc_status == "PASS" and (not control_status or control_status == "FAIL"):
        return "foundry"
    return config.verifier_engine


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
            recompile=config.recompile,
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


def _deployment_truth_payload(config: PipelineConfig, model: VerifiedModel) -> dict:
    """The runtime-bound truth a deployed-address finding must carry."""
    if not config.address:
        return {}
    binding = model.binding or {}
    runtime = dict(binding.get("runtime") or {})
    attestation = model.attestation or {}
    bound = bool(model.source_bound)
    return {
        "status": "SOURCE_VERIFIED" if bound else "BYTECODE_ONLY",
        "address": config.address.lower(),
        "chain_id": config.chain_id,
        "source_status": attestation.get("status", ""),
        "source_compiler": attestation.get("compiler", ""),
        "source_fingerprint": binding.get("source_fingerprint", ""),
        "source_bound": bound,
        "runtime_binding": runtime,
        "limitations": [] if bound else [
            "verified source was not recompiled and bound to the deployed runtime"
        ],
        "note": "verified source is not a semantic equivalence proof",
    }


def _source_deployment_truth(config: "PipelineConfig",
                             files: dict[str, str]) -> dict:
    """Bind a local tree to the runtime the operator named (read-only).

    An operator who supplies an address makes the *deployment* part of the
    claim, so the tree is recompiled and compared with the runtime before any
    finding is written. A failed bind leaves the deployment unproven -- it is
    never read as disproven, and it never becomes a live-deployment claim.
    """
    from .ingest.truth import truth_from_local_source

    runtime = config.runtime_code
    if runtime is None and config.rpc:
        from .deployed import verify_contract

        deployment = verify_contract(config.address, config.rpc, at_block=config.block)
        if deployment.verified and deployment.code:
            runtime = bytes.fromhex(deployment.code[2:])
    truth = truth_from_local_source(
        config.address, config.chain_id, files, runtime or b"",
        block=config.block, recompile=config.recompile,
        include_paths=config.include_paths, remappings=config.remappings,
        project_root=_project_root(config.source_path, config.project_root))
    return truth.to_dict()


#: Where ``ingest.deps`` materialises the packages a tree's manifests declare.
VENDORED_INCLUDE = "vendor/npm"


def _include_paths_with_vendored(config: PipelineConfig) -> tuple[str, ...]:
    """The operator's include paths plus the vendored dependency root.

    ``ingest.deps`` extracts every declared package under ``vendor/npm``, so a
    bare import such as ``@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol``
    resolves there. Without this the compiler stage failed with "File not found"
    on a tree whose dependencies had just been made readable.
    """
    root = Path(config.source_path)
    if root.is_file():
        root = root.parent
    vendored = root / VENDORED_INCLUDE
    # Absolute, against the project root: ``compile_sources`` stages the tree
    # into a temp directory, so a relative path resolved there is dropped.
    project = _project_root(config.source_path, config.project_root)
    paths: list[str] = []
    for raw in config.include_paths:
        candidate = Path(raw).expanduser()
        if not candidate.is_absolute():
            candidate = project / candidate
        text = str(candidate.resolve())
        if text not in paths:
            paths.append(text)
    if vendored.is_dir() and str(vendored.resolve()) not in paths:
        paths.append(str(vendored.resolve()))
    return tuple(paths)


def _source_model_binding(result) -> tuple[dict, dict, bool]:
    """The attestation, binding and ``source_bound`` a source model carries.

    A source run with no named deployment stays source-only (``source_bound``
    false); one that bound a runtime carries that truth into the finding, which
    is what lets an address claim reach ``CONFIRMED``.
    """
    truth = getattr(result, "deployment", None) or {}
    if not truth:
        return {}, {}, False
    return truth, {"runtime": dict(truth.get("runtime_binding") or {})}, bool(
        truth.get("source_bound"))


def _write_report_if_live(result, record, repo, config) -> None:
    """Write a report only when the finding is bound to a live deployment.

    A source-only witness may still be recorded as a lead, but it is not a
    submittable report: writing one is how a non-live bug reaches a program and
    gets rejected. The refusal is recorded on the stage, never silent.
    """
    if not config.write_report:
        return
    from .liveness import DeploymentLiveness

    if (record.effective_deployment_status() != DeploymentLiveness.LIVE.value
            and not record.source_only_authorized):
        _stage(result, "report", "REFUSED",
               "a source-only finding is not a submittable report")
        return
    if not record.is_confirmed():
        missing = record.missing_confirmation_fields()
        _stage(result, "report", "REFUSED",
               f"verdict is {record.status or 'missing'}, not CONFIRMED"
               + (f" (missing {', '.join(missing)})" if missing else ""))
        return
    report_path = (Path(config.reports_root) / f"{record.finding_id}.md").resolve()
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(repo.export_markdown(record), encoding="utf-8")
    result.report_path = str(report_path)
    _stage(result, "report", "WRITTEN", f"confirmed finding written to {report_path}")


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
        f"unbacked liability {acct.get('unbacked_liability', 0)}, "
        f"value created {acct.get('value_created', 0)}, "
        f"repeatable={acct.get('repeatable', False)}"
        if impact else
        "state manipulation was reproduced; no tracked value movement, so financial "
        "impact is not established"
    )
    control_ok = (verification.get("checks", {}).get("control_integrity", {})
                  .get("passed") is True)
    deployment_truth = _deployment_truth_payload(config, model)
    from .liveness import classify_deployment_truth
    deployment_status, _ = classify_deployment_truth(deployment_truth)
    return FindingRecord(
        finding_id=_finding_id(config.chain_id, config.address, invariant_id,
                               certificate.get("witness", [])),
        title=(f"{invariant_id} violated in {contract}"
               + (f" at {config.address.lower()}" if config.address else "")),
        target=config.address.lower(),
        component=(contract if ":" in contract else f"ingest:{contract}"),
        affected_version=identity.commit or model.binding.get("source_fingerprint", ""),
        category="value-conservation" if invariant_id.startswith("conservation:") else "invariant-violation",
        severity=config.severity or "unrated",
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
            (f"local {'protocol ' if config.protocol else ''}source model at "
             f"{config.source_path}; "
             if config.source_path else
             f"verified source model at chain {config.chain_id}, "
             f"address {config.address.lower()}; ")
            + ("source-level Foundry PoC: " + str(poc.get("status", ""))
               if poc else "Python statement-subset model (no Foundry PoC was run)")
        ),
        repro_steps=_sequence_text(steps),
        repro_commands=[
            (f"blackheart pipeline --source {config.source_path} "
             f"{'--protocol ' if config.protocol else ''}"
             f"--contract {config.contract_name} --max-depth {config.max_depth}"
             if config.source_path else
             f"blackheart pipeline --chain-id {config.chain_id} "
             f"--address {config.address.lower()} --max-depth {config.max_depth}")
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
            "sequences are outside the bound. "
            + (f"Model coverage: {len(model.model_coverage.get('gaps') or [])} reachable "
               f"gap(s), fingerprint {model.model_coverage.get('fingerprint', '')}. "
               if model.model_coverage else "")
            + ("the witness also runs as a source-level Foundry test. "
               if (poc or {}).get("status") == "PASS"
               else "A model-level reproduction is not a Foundry PoC. ")
            + (f"the impact class is the operator's assessment ({config.severity}); "
               "the program's official policy decides whether it is paid."
               if config.severity else
               "Severity is unrated: the program's official policy decides it.")
        ),
        integrity_impact="value accounting or state invariant violated",
        affected_scope=(f"{contract} in {config.source_path}" if config.source_path
                        else f"{contract} at {config.address.lower()}"),
        exploit_prerequisites=["verified source", "reachable unprivileged operation"],
        severity_justification=(
            f"operator-assessed impact class: {config.severity}; the program's own "
            "table decides whether that class is paid"
            if config.severity else
            "not assigned; eligibility and severity come from the program policy"),
        recommended_fix=f"restore {invariant_id}; add a regression test for the witness sequence",
        invariants_to_restore=[invariant_id],
        regression_tests=["re-run the witness and assert the invariant holds"],
        retest_result="guarded control clean" if control_ok else "not retested against a control",
        report_status="not-prepared",
        submission_status="not-submitted",
        review_independence=ReviewIndependence.UNRECORDED.value,
        authorizations=[config.scope_reference] if config.scope_reference else [],
        deployment_truth=deployment_truth,
        deployment_status=deployment_status,
    )


def _certificate_cache_dir() -> str:
    """Where the deterministic certificate cache lives, or ``""`` when disabled.

    The certifier is the expensive, deterministic stage, so the same surface and
    budgets always reach the same certificate. Reusing it turns a re-run after a
    one-line change into the work of that change. ``BLACKHEART_CERT_CACHE=off``
    disables it; ``BLACKHEART_CERT_CACHE_DIR`` relocates it.
    """
    if os.environ.get("BLACKHEART_CERT_CACHE", "on").strip().lower() in {
            "0", "off", "no", "false", "disabled"}:
        return ""
    override = os.environ.get("BLACKHEART_CERT_CACHE_DIR", "").strip()
    if override:
        return override
    return str(Path.home() / ".blackheart" / "cache" / "certificates")


def _scaled_sequence_budget(config: "PipelineConfig", target: Any) -> int:
    """The sequence budget for a target, scaled so the *work* is bounded.

    Each sequence applies one alphabet symbol per step, so a fixed sequence
    count costs more the wider the alphabet is: a composed protocol's 256-symbol
    alphabet spent the whole 200,000-sequence budget for minutes before the
    fallback even started. The budget is capped at ``_MAX_OPERATION_APPLICATIONS``
    applications so any model finishes, and the run reports the budget it spent.
    """
    try:
        from .assurance.certify import build_alphabet

        operations = len(build_alphabet(target)) or 1
    except Exception:  # noqa: BLE001 -- an unmeasurable alphabet keeps the budget
        return config.certify_max_sequences
    if operations <= 1:
        return config.certify_max_sequences
    cap = int(getattr(config, "max_applications", 0)
              or _MAX_OPERATION_APPLICATIONS)
    return max(5_000, min(config.certify_max_sequences, cap // operations))


def _conditioned_certify_config(config: "PipelineConfig",
                                target: Any) -> tuple[Any, dict]:
    """The certifier config for a run, conditioned by ``config.profile`` if set.

    The profile derives the search depth and, for a one-transaction actor, the
    actor filter -- the same conditioning ``blackheart adversary search`` applies.
    With no profile the pre-existing budget is returned unchanged, so a caller
    that never sets one sees exactly the old behaviour.
    """
    from .assurance.certify import CertifyConfig

    base = dict(max_sequences=_scaled_sequence_budget(config, target),
                price_findings=False, time_budget=config.time_budget,
                max_states=config.certify_max_states,
                cache_dir=_certificate_cache_dir())
    if not config.profile:
        return CertifyConfig(max_depth=config.max_depth,
                             actor=config.actor or "attacker", **base), {}
    from .adversary import profile as get_profile
    from .adversary.search import conditioning_for, detect_actor

    actor = config.actor or detect_actor(target)
    cond = conditioning_for(get_profile(config.profile), actor=actor)
    return (CertifyConfig(max_depth=cond.max_depth,
                          actor_filter=cond.actor_filter, actor=cond.actor, **base),
            cond.to_dict())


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

    runtime_code: Optional[bytes] = config.runtime_code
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
                               repository=repository, commit=commit,
                               # The engine stage names the same contract without
                               # the pipeline's own namespace prefix.
                               aliases=(contract.name,))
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
    result.model_coverage = dict(model.model_coverage or {})
    _stage(result, "coverage",
           "COMPLETE" if result.model_coverage.get("complete", True) else "INCOMPLETE",
           (f"{result.model_coverage.get('summary', {}).get('modelled_functions', 0)}/"
            f"{result.model_coverage.get('summary', {}).get('reachable_functions', 0)} "
            f"reachable functions modelled"
            if result.model_coverage else "no model coverage ledger"),
           result.model_coverage)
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
               _impact_line(account.to_dict())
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
        # An explicitly supplied guarded twin is rendered into the PoC, so the
        # reviewer gets an *executed* control instead of an assertion about one.
        # Without it the twin's rejection is never run and a REJECT follows.
        control_name = config.control_contract or ""
        poc_files = source_files(att)
        if control_name and config.control_source:
            twin_files = _read_source_files(config.control_source)
            poc_files = {**poc_files, **twin_files}
        candidate = render_source_poc(
            poc_files, model.contract or contract.name,
            report.path if report is not None else "", steps, invariant_id,
            constructor_args=config.constructor_args,
            deployed_address=config.address if config.rpc else "",
            proxy=config.proxy,
            control_name=control_name,
        )
        if not candidate.rendered:
            result.poc = candidate.to_dict()
            _stage(result, "poc", candidate.status, candidate.reason,
                   candidate.to_dict())
        else:
            poc_compat, poc_repo, poc_commit = _poc_gate(config, identity)
            outcome = execute_source_poc(
                candidate, compatibility=poc_compat,
                target_component=identity.name, repository=poc_repo,
                commit=poc_commit, timeout=config.poc_timeout,
                runner=getattr(config, "poc_runner", None),
                fork_url=config.rpc, fork_block=config.block,
            )
            _record_poc_source(result, candidate, outcome)
            _stage(result, "poc", outcome.status, outcome.detail,
                   result.poc)
            if outcome.control is not None:
                result.poc_control = outcome.control.as_dict()
                _stage(result, "poc-control", outcome.control.status,
                       _control_stage_detail(outcome.control.status,
                                             outcome.control.detail),
                       result.poc_control)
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
        if _control_declares(control_invariants, invariant_id,
                             control_contract.name):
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
            producer_engine=config.producer_engine,
            verifier_engine=_verifier_engine(config, result),
            require_distinct_engine=config.require_independent_engine,
            require_distinct_semantics=config.require_independent_engine,
        ),
    )
    from .adversary.search import resolve_actor
    from .invariants.engine import attacker_reachable

    actor = resolve_actor(model.target, config.actor)
    violation = Violation(
        invariant_id=invariant_id, sequence=steps, minimal_sequence=steps,
        seed=0, actor_roles=sorted({s.actor for s in steps}),
        observed=(certificate.get("trace") or [{}])[-1].get("state", {}),
        reachable_by_attacker=attacker_reachable(model.target, steps, actor),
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
        result.reasons.extend(result.verification.get("reasons", []))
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
            "poc_control": result.poc_control,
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

    _write_report_if_live(result, record, repo, config)
    return result


# --------------------------------------------------------------------------- #
# Source-only pipeline
# --------------------------------------------------------------------------- #

def _project_root(source_path: str, explicit: str = "") -> Path:
    """Find the nearest project manifest, not merely the file's parent.

    A source at ``src/Vault.sol`` must discover ``foundry.toml`` at the project
    root; otherwise its remappings and ``lib/`` dependencies are invisible and a
    compilable project is reported as unresolved.
    """
    if explicit:
        return Path(explicit).expanduser().resolve()
    root = Path(source_path).expanduser().resolve()
    start = root if root.is_dir() else root.parent
    for candidate in (start, *start.parents):
        for manifest in ("foundry.toml", "hardhat.config.js", "hardhat.config.ts"):
            if (candidate / manifest).is_file():
                return candidate
    return start


def _unsupported_source_reason(path: str) -> str:
    """Why the Solidity pipeline cannot read this tree, and which engine can.

    A tree with no Solidity is not a Solidity target. The language registry names
    the model family and the command that runs it, so the refusal points at the
    engine that does the work instead of reporting a scan that never happened.
    """
    from . import languages
    from .ingest import detect_language

    detected = detect_language(str(path))
    language = languages.canonical(detected)
    entry = languages.get(language) if language else None
    if entry is None:
        return (f"no Solidity source found at {str(path)!r}, and the tree's "
                f"language ({detected!r}) is not in the language registry: no "
                "model is claimed")
    command = f" Run `{entry.command}`." if entry.command else ""
    limitation = f" Limitation: {entry.limitation}" if entry.limitation else ""
    return (f"no Solidity source found at {str(path)!r}: its language is "
            f"{language!r} (tier {entry.tier}).{command}{limitation}").strip()


def _solc_binary(requested: str) -> str:
    """Resolve a compiler request (a version, or a path) to a binary."""
    from .ingest.solc import _resolve_compiler

    resolved = _resolve_compiler(requested, ())
    return resolved[1] if resolved else ""


def _read_source_files(path: str) -> dict[str, str]:
    """Read a local Solidity file or tree, using the same hygiene as ingest.

    A single file is expanded through its relative imports. Without that, a
    contract that imports ``./MockERC20.sol`` compiles alone in a temp tree and
    the compiler path degrades to the lexer for a reason that is not the source's
    fault. Absolute/package imports are left to the compiler's include paths.
    """
    from .control import load_source_tree

    root = Path(path).expanduser()
    if not root.is_file():
        return load_source_tree(root)
    import_re = re.compile(
        r"""import\s+(?:[^;"']*?\s+from\s+)?["']([^"']+)["']""")
    files: dict[str, str] = {}
    base = root.parent.resolve()
    queue = [root.resolve()]
    while queue:
        current = queue.pop()
        try:
            key = str(current.relative_to(base)).replace("\\", "/")
        except ValueError:
            key = current.name
        if key in files or not current.is_file():
            continue
        text = current.read_text(encoding="utf-8", errors="replace")
        files[key] = text
        for spec in import_re.findall(text):
            if not spec.startswith("."):
                continue
            candidate = (current.parent / spec).resolve()
            if candidate.is_file():
                queue.append(candidate)
    return files


def _source_contracts(files: dict[str, str]):
    return tuple(
        contract for name, text in sorted(files.items())
        for contract in scan_source(text, name)
    )


def _load_ast_units(path: str) -> list[tuple[str, dict]]:
    """Read AST units as ``(source_path, ast)``, preserving source order.

    A solc ``src`` field's third component is an index into the compilation's
    source list. The path must travel with the AST, or a body is sliced from
    whichever file happens to sort first.
    """
    root_path = Path(path).expanduser()
    if root_path.is_dir():
        units: list[tuple[str, dict]] = []
        for candidate in sorted(root_path.glob("*.json")):
            units.extend(_load_ast_units(str(candidate)))
        return units
    payload = json.loads(root_path.read_text(encoding="utf-8"))
    units: list[tuple[str, dict]] = []
    if isinstance(payload, dict) and isinstance(payload.get("nodes"), list):
        units.append(("", payload))
    elif isinstance(payload, dict) and isinstance(payload.get("AST"), dict):
        units.append(("", payload["AST"]))
    sources = payload.get("sources") if isinstance(payload, dict) else None
    if isinstance(sources, dict):
        for source_path, source in sources.items():
            if not isinstance(source, dict):
                continue
            ast = source.get("AST") or source.get("ast")
            if isinstance(ast, dict) and isinstance(ast.get("nodes"), list):
                units.append((str(source_path), ast))
    # Foundry build-info: {"output": {"sources": {path: {"ast": {...}}}}}
    output = payload.get("output") if isinstance(payload, dict) else None
    build_sources = output.get("sources") if isinstance(output, dict) else None
    if isinstance(build_sources, dict):
        for source_path, source in build_sources.items():
            ast = source.get("ast") if isinstance(source, dict) else None
            if isinstance(ast, dict) and isinstance(ast.get("nodes"), list):
                units.append((str(source_path), ast))
    return units


def _load_ast_roots(path: str) -> list[dict]:
    """Backward-compatible AST-only view used by callers that do not need paths."""
    return [ast for _, ast in _load_ast_units(path)]


def _tree_path(source_path: str, files: dict[str, str]) -> str:
    """The tree-relative name of a compiled source, for evidence.

    A compiler names a source by its own path (``src/Solvency.sol`` for a Foundry
    project); the tree reader names the same file ``Solvency.sol``. Evidence and
    control matching both key on the tree path, so the surface must carry it.
    """
    if source_path in files:
        return source_path
    wanted = Path(source_path).name
    matches = [key for key in files
               if Path(key).name == wanted or key.endswith(source_path)
               or source_path.endswith(key)]
    return min(matches, key=len) if matches else source_path


def _assumed_token_names(contracts: Any) -> tuple[str, ...]:
    """The assumed standard ERC20s in a composition, by their marker path.

    A surface created by ``assume_referenced_erc20`` carries
    ``<assumed-ERC20:NAME>`` as its path, so a token the *tree* implements (also
    canonically named) is never declared assumed. ``build_protocol`` needs the
    names to seed the actors' balances and allowances in them; without it the
    composed token is just another contract and every plan that pulls a token
    reverts on a zero allowance.
    """
    surfaces = (contracts.values() if isinstance(contracts, dict)
                else (contracts or ()))
    return tuple(
        surface.name for surface in surfaces
        if str(getattr(surface, "path", "") or "").startswith("<assumed-ERC20:"))


def _composition_surface_source(ast_units: Any,
                               chosen_surface: dict[str, str]) -> str:
    """The surface a composition reads: the one the model chose.

    A compiled AST that models *less* of a contract than the lexer is recorded
    as a lexer preference; the composition must follow it, or every construct
    the lexer recovered is lost again when the model is composed.
    """
    if ast_units and chosen_surface.get("source") != "lexer":
        return "ast"
    return chosen_surface.get("source", "scanner")


def _composition_surfaces(
    contracts: tuple[Any, ...],
    surface_source: str,
    files: dict[str, str],
) -> tuple[tuple[Any, ...], str]:
    """The surfaces a composition is built from, and the label it reports.

    A protocol composition used to fall back to the lexical surface even when
    the operator asked for the compiler: the AST surface's declared contract
    types did not resolve to the link resolver's vocabulary, and its bodies lost
    a commented statement. Both are fixed, so when the compiler front produced
    the surfaces, the composition is built from them -- and the label says which
    surface actually ran. A compilate that yielded nothing keeps the scanner and
    says why through ``ast_reason``.
    """
    if surface_source == "ast" and contracts:
        selected = tuple(contracts)
    else:
        selected = _source_contracts(files)
    # One hygiene and one token assumption for both front ends. A vendored
    # dependency (``lib/``, ``node_modules/``) is a declaration source, never a
    # target: composing OpenZeppelin's ``SafeERC20`` made its own private
    # ``_safeTransferFrom`` an unmodelled operation of the protocol. And a
    # canonical ERC20 the target only references (``IERC20 private immutable``)
    # is assumed, or every ``transfer``/``transferFrom`` receiver resolves to
    # nothing and the token movement is invisible.
    from .ingest.token_interface import assume_referenced_erc20
    from .source_tree import is_build_path

    kept = {}
    for index, surface in enumerate(selected):
        if is_build_path(getattr(surface, "path", "")
                         or getattr(surface, "file", "") or ""):
            continue
        kept[getattr(surface, "name", "") or f"surface-{index}"] = surface
    assumed, _notes, _names = assume_referenced_erc20(kept)
    if len(kept) == len(selected) and not _names:
        return selected, surface_source
    return tuple(assumed.values()), surface_source


def _unresolved_note(report: Any) -> str:
    """The composition's unresolved-link warning, as a model-stage clause.

    A call the composition cannot resolve is a gap, never a no-op. The model
    line carried only the surface reason, so a partially-resolved composition
    read as a fully-modelled one; the count is surfaced here instead.
    """
    for note in getattr(report, "notes", ()) or ():
        if "could not be resolved" in str(note):
            return str(note)
    return ""


def _source_text_for(source_path: str, files: dict[str, str]) -> str:
    if source_path in files:
        return files[source_path]
    wanted = Path(source_path).name
    for key, text in files.items():
        if Path(key).name == wanted or key.endswith(source_path) or source_path.endswith(key):
            return text
    return ""


def _ast_contracts_units(units: list[tuple[str, dict]], files: dict[str, str]):
    from .ingest.ast_surface import surfaces_from_ast

    # solc's ``src`` third field is an index into the compilation's ordered
    # source list, which is sorted by path. Building ``texts`` in the order the
    # units happened to arrive points every contract at another file's text, so
    # ``FunctionSurface.body`` came back empty and every consumer of a body --
    # link inference above all -- saw a contract that calls nothing.
    named = sorted(((path, ast) for path, ast in units if path),
                   key=lambda item: item[0])
    texts = [_source_text_for(path, files) for path, _ in named]
    paths = [_tree_path(path, files) for path, _ in named]
    contracts = []
    for _, ast in units:
        # A named unit belongs to the compilation's ordered source list. An
        # unnamed unit is a single source unit, so the one text is its source.
        contracts.extend(surfaces_from_ast(ast, texts if named else files,
                                           paths=paths))
    return tuple(contracts)


def _ast_contracts_from_artifacts(artifacts, files: dict[str, str]):
    """Map each compiled artifact's AST against the compiled source order."""
    from .ingest.ast_surface import surfaces_from_ast

    # Each artifact carries its own file's source-unit AST, and the ``src``
    # offsets are relative to *that* file. Hand the unit its own text: resolving
    # it by a guessed global order emptied every ``FunctionSurface.body``, so
    # link inference saw a contract that calls nothing and the composition
    # collapsed to the target and its bases.
    seen: set[tuple[str, str, int]] = set()
    contracts = []
    for artifact in artifacts.values():
        ast = getattr(artifact, "ast", None)
        if not ast:
            continue
        unit = _tree_path(str(artifact.path).split(":", 1)[0], files)
        for surface in surfaces_from_ast(ast, {unit: _source_text_for(
                str(artifact.path).split(":", 1)[0], files)}, paths=unit):
            key = (surface.name, surface.path, surface.line)
            if key in seen:
                continue
            seen.add(key)
            contracts.append(surface)
    return tuple(contracts)


def _with_declaration_surfaces(contracts, files: dict[str, str]):
    """Add the lexer's declaration-only surfaces the AST set cannot carry.

    A module such as Solarity's ``Globals.sol`` declares only file-scope
    constants, so it produces no compiler artifact and the AST walk never sees
    it. Its names are still read by every importer, and without them the
    identifier audit marked ``stake``/``withdraw``/``claim`` unmodelled on a
    real tree. The lexer reads declarations reliably, so they are merged in;
    only surfaces that carry no code are added, never a competing body.
    """
    from .ingest.solidity import scan_source

    names = {c.name for c in contracts}
    extra = []
    seen: set[str] = set()
    for path, text in files.items():
        if not isinstance(text, str):
            continue
        for surface in scan_source(text, path):
            # Two files are two sources even when the stem is the same: a
            # Foundry tree has a ``Constants.sol`` per vendored library, and
            # deduplicating on the stem dropped the target's own constants.
            if surface.kind != "file" or surface.path in seen:
                continue
            if surface.name in names:
                continue
            if surface.file_constants or surface.file_structs:
                seen.add(surface.path)
                extra.append(surface)
    return tuple(contracts) + tuple(extra)


def _ast_contracts(roots: list[dict], files: dict[str, str]):
    from .ingest.ast_surface import surfaces_from_ast

    contracts = []
    for root in roots:
        contracts.extend(surfaces_from_ast(root, files))
    return tuple(contracts)


_HARNESS_PATH_RE = re.compile(
    r"(?:^|/)(?:test|tests|snapshots|scripts|mock|mocks|dev)(?:/|$)")


def _is_harness_path(path: str) -> bool:
    """True for a test, script, mock or snapshot tree.

    The source pipeline reads the whole tree, including the harness. A harness
    with more external functions than the production contract used to win the
    default selection, so the model was built from test code. The production
    surface is the target; a harness is only a fallback when nothing else exists.
    """
    return is_harness_path(path)


def _impact_line(account: dict) -> str:
    """The priced consequence of a witness, including unbacked claims."""
    from .value import impact_line

    return impact_line(account)


def _is_actor_receiver(receiver: str) -> bool:
    """True only when the *receiver* is the actor, not a key it indexes.

    ``msg.sender.call(...)`` hands control to the actor; ``balances[msg.sender]
    .push(...)`` calls a data structure the actor happens to index. Substring
    matching confused the two and composed the DAO with itself because a vote
    register is keyed by the caller.
    """
    text = re.sub(r"\s+", "", str(receiver or ""))
    for cast in ("payable", "address"):
        if text in (f"{cast}(msg.sender)", f"{cast}(tx.origin)"):
            return True
    return text in ("msg.sender", "tx.origin")


def _calls_back_to_actor(target) -> bool:
    """True when a modelled operation calls code the actor controls.

    The single-contract engine records such a call but has no re-entry, so a
    search over it is a clean search over a model that cannot express the
    attack. The composer gives the callback a ``__reenter__`` parameter; this is
    how the pipeline decides to use it.
    """
    for op in getattr(target, "op_models", lambda: ())():
        for call in getattr(op, "calls", ()):
            if _is_actor_receiver(getattr(call, "receiver", "")):
                return True
    return False


def _declared_token_reason(contract, contracts) -> str:
    """Why a contract holding a declared token must be composed, not searched alone.

    A single-contract model cannot move a token's balances, so a clean result
    over one says nothing about the contract's token invariants. Naming the
    assumption here is what keeps that from being reported as a clean target.
    """
    from .ingest.token_interface import is_canonical_token_name, is_erc20_interface

    by_name = {getattr(item, "name", ""): item for item in contracts or ()}
    for _name, typ in dict(getattr(contract, "state_types", ()) or ()).items():
        surface = by_name.get(typ)
        if surface is not None and is_erc20_interface(surface):
            return (f"composed with a standard ERC20 assumed for interface {typ} "
                    f"(declared, never implemented), so token movement is modelled")
        if surface is None and is_canonical_token_name(typ):
            # The interface lives in a vendored dependency the hygiene loader
            # skips (``IERC20 private immutable _bnkr``): the token is assumed,
            # and a single-contract search cannot move its balances.
            return (f"composed with a standard ERC20 assumed for {typ} "
                    f"(declared only in a skipped dependency), so token movement "
                    f"is modelled")
    return ""


def _declared_receiver_types(contract, by_name: dict[str, Any]) -> dict[str, str]:
    """Receiver name -> the in-tree contract its declared type resolves to.

    A call's receiver is often a parameter (``function f(IEscrow escrow)``) or a
    state variable, so both are read. An interface declared in the tree resolves
    to the one implementation beside it (``IEscrow`` -> ``Escrow``), which is what
    the composition links against; the interface itself is a declaration and
    models nothing.
    """
    declared: dict[str, str] = {}
    for name, typ in getattr(contract, "state_types", ()) or ():
        declared.setdefault(str(name), str(typ))
    for fn in getattr(contract, "functions", ()) or ():
        for raw in getattr(fn, "params", ()) or ():
            words = [w for w in str(raw).replace(",", " ").split()
                     if w not in ("memory", "calldata", "storage", "payable",
                                  "indexed")]
            if len(words) >= 2:
                declared.setdefault(words[-1], " ".join(words[:-1]))

    resolved: dict[str, str] = {}
    for name, typ in declared.items():
        base = typ.split("[", 1)[0].strip()
        if base not in by_name:
            continue
        surface = by_name[base]
        if getattr(surface, "declaration_only", False) or not any(
                (getattr(f, "body", "") or "").strip()
                for f in getattr(surface, "functions", ()) or ()):
            concrete = base[1:] if base.startswith("I") else base
            if concrete in by_name and concrete != base:
                resolved[name] = concrete
                continue
        resolved[name] = base
    return resolved


def _in_tree_call_reason(contract, report, contracts) -> str:
    """Why a contract that calls a sibling contract must be composed.

    A single-contract model records the external call but cannot apply the
    callee's state changes, so a token-backed bank's withdraw would be searched
    over a model where the token never moves. If the receiver's declared type is
    a contract in the same tree, the composition can model it and the
    single-contract search cannot.

    The receiver is read from the model's recorded external calls when it has
    them, and from the function bodies otherwise: an AST synthesiser indexes the
    statements but does not keep a call list, and a call via a function parameter
    or a cast (``IEscrow(escrow).withdraw(...)``) is not a state variable. Both
    forms are in-tree edges, so both are detected rather than one being assumed.
    """
    by_name = {getattr(c, "name", ""): c for c in contracts or ()}
    resolved = _declared_receiver_types(contract, by_name)
    for call in getattr(report, "external_calls", ()) or ():
        _, _, rhs = str(call).partition("->")
        receiver = rhs.split(".", 1)[0].strip()
        typ = resolved.get(receiver)
        if typ and typ in by_name and typ != getattr(contract, "name", ""):
            return (f"composed with in-tree contract {typ} (receiver "
                    f"{receiver}) so the external call's effects are modelled")

    bodies = " ".join(str(getattr(fn, "body", "") or "")
                      for fn in getattr(contract, "functions", ()) or ())
    if not bodies:
        return ""
    for name, typ in resolved.items():
        if typ in by_name and typ != contract.name and re.search(
                rf"\b{re.escape(name)}\s*\.", bodies):
            return (f"composed with in-tree contract {typ} (receiver "
                    f"{name}) so the external call's effects are modelled")

    def _modelled(surface: Any) -> bool:
        return any((getattr(fn, "body", "") or "").strip()
                   and not getattr(fn, "declaration_only", False)
                   for fn in getattr(surface, "functions", ()) or ())

    # A cast names a type, and only a type with an implementation beside it is
    # something the composition can model; a bare interface with no concrete
    # sibling (an external ERC20, say) must not trigger a composition that
    # cannot model it either.
    for typ, surface in by_name.items():
        if typ == contract.name or len(typ) < 2:
            continue
        concrete = (_modelled(surface) or
                    (typ.startswith("I") and _modelled(by_name.get(typ[1:], None))))
        if concrete and re.search(rf"\b{re.escape(typ)}\s*\(", bodies):
            return (f"composed with in-tree contract {typ} (a receiver of that "
                    f"type is used in the source) so its effects are modelled")
    return ""


def _surface_preference(ast_report, ast_cov, lex_report, lex_cov) -> str:
    """Which surface's model to keep: the one that covers more of the contract.

    Neither a raw modelled count nor a raw gap count is a fair comparison: the
    two surfaces disagree about what a gap is (an AST that resolves an in-tree
    callee reports a statement gap where the lexer reports an external edge),
    and a front that models five more operations while leaving eight more
    reachable items unread is the *less* complete model of the contract. The
    share of the contract inside the model -- ``modelled / (modelled + gaps)``
    -- normalises both counts, so a bigger ledger cannot buy a win on volume
    alone. An exact tie keeps the compiler AST, which carries the dependency
    sources with it.
    """

    def score(report, cov):
        modelled = len(getattr(report, "modelled_ops", ()) or ())
        gaps = len(cov.gaps)
        total = modelled + gaps
        return (modelled / total if total else 0.0, modelled)

    return "lexer" if score(lex_report, lex_cov) > score(ast_report, ast_cov) else "ast"


def _implementation_score(contract):
    """Rank same-named surfaces: production over harness, bodies over declarations.

    A name can collide with an interface stub in another file (the DAO ships a
    ``contract DAO`` interface in ``simpleWithdrawTrustee.sol`` beside the real
    ``DAO.sol``). Selecting the stub models nothing and reports a false clean.
    """
    return implementation_score(contract)


def _contract_registry(contracts) -> dict[str, Any]:
    """One surface per name, preferring an implementation over a stub."""
    return tree_registry(contracts)


def _import_closure_registry(source_path: str, contract, project_root: str = "") -> dict[str, Any]:
    """The target's own import closure: inherited bases under ``lib/``/``node_modules``.

    A base a contract inherits may live in a vendored dependency the hygiene loader
    skips (OpenZeppelin ``Ownable2Step`` under ``lib/``), so its modifier body
    (``onlyOwner``) and state are unreadable and every guarded operation stays a gap.
    Resolve only the target's own import closure -- never the whole tree, and never
    composed as a target -- so an inherited guard resolves. A dependency not on disk
    stays a named gap. In-tree surfaces win: the caller merges with ``setdefault``.
    """
    from .ingest.import_resolve import resolve_dependencies

    root = _project_root(source_path, project_root)
    path = Path(contract.path)
    abs_path = path if path.is_absolute() else (Path(source_path).expanduser() / path)
    try:
        rel = str(abs_path.resolve().relative_to(root))
    except (ValueError, OSError):
        rel = contract.path
    try:
        closure, _gaps = resolve_dependencies(root, [rel])
    except Exception:
        return {}
    return closure



def _pick_contract(contracts, name: str = ""):
    if name:
        named = [c for c in contracts if c.name == name]
        if named:
            return max(named, key=_implementation_score)
        return None
    production = tuple(c for c in contracts if not _is_harness_path(c.path))
    return best_contract(production or contracts)


_FOUND_STATUSES = frozenset(
    {"REPRODUCED", "CONFIRMED", "VERIFIED", "STRONGLY_SUPPORTED"})

#: A default source run screens at most this many contracts before it names the
#: candidates instead of sweeping a large tree blindly.
_SWEEP_CAP = 12

#: A rooted protocol composition follows the target's call closure across the
#: whole tree, so it is bounded here: the certifier enumerates sequences over
#: every composed operation, and a closure of 80 contracts is not searchable.
#: What the cap leaves out is named in the report, and a call into a dropped
#: contract stays an unresolved link -- a gap, never a no-op.
_MAX_PROTOCOL_COMPOSITION = 16
#: The enumeration's *work* bound, not its sequence count. Each sequence applies
#: one operation per step, so a fixed sequence budget costs more on a composed
#: protocol than on one contract -- a 32-operation composition ran the 200,000
#: sequence budget for minutes and a large tree never returned. The sequence
#: budget is scaled down as the alphabet grows, and the run reports the budget it
#: actually spent.
_MAX_OPERATION_APPLICATIONS = 4_000_000


def _is_vendored_path(path: str) -> bool:
    """True for a dependency vendored for its declarations, not for screening.

    A dependency is a declaration source: its base classes and constants are what
    make the program's own contracts modellable. Screening one as a candidate
    would put a fully modelled OpenZeppelin base ahead of the protocol.
    """
    from .ingest.deps import is_vendored_path

    return is_vendored_path(path)


def _production_contracts(contracts):
    production = tuple(c for c in contracts
                       if not _is_harness_path(c.path) and not _is_vendored_path(c.path))
    return production or tuple(contracts)


def _sweep_priority(contract) -> int:
    """Rank a contract by how likely its code moves value for an unprivileged caller.

    A large tree is screened in this order, so the contract that pays out is
    reached before the budget runs out. It is a heuristic over the recovered
    surface, not a claim about the code.
    """
    score = 0
    for fn in contract.functions:
        if not fn.externally_callable:
            continue
        body = fn.body or ""
        if "payable" in (fn.mutability or "") or "payable" in body:
            score += 4
        if (".transfer(" in body or ".call" in body or ".send(" in body
                or "transferFrom" in body):
            score += 3
        if "msg.sender" in body or "tx.origin" in body:
            score += 1
    return score


def _has_entry_point(contract) -> bool:
    """Does an unprivileged caller have anything to call on this contract?"""
    return any(getattr(fn, "externally_callable", False)
               for fn in getattr(contract, "functions", ()))


def _sweep_order(contracts):
    ordered, seen = [], set()
    for c in sorted(contracts, key=lambda c: (
            _sweep_priority(c),
            sum(1 for f in c.functions if f.externally_callable),
            len(c.state_vars), c.name), reverse=True):
        if c.name in seen:
            continue
        seen.add(c.name)
        ordered.append(c)
    return ordered


def _protocol_roots(surfaces):
    """The composition's roots: ranked, bounded, and named when the cap bites.

    Composing every contract in a large tree does not merely dilute the search,
    it never finishes -- the composition synthesises each sub-state before the
    certifier runs, so a tree with a thousand vendored contracts and one
    protocol spent half an hour before the first sequence. The roots are the
    ranked production contracts that expose an entry point, capped at
    ``_MAX_PROTOCOL_COMPOSITION``; what the cap leaves out is returned so the
    run can report INCOMPLETE instead of a clean result over unexamined code.
    """
    # Only a concrete contract is a deployable target: a library's code runs in
    # its caller and an abstract base runs in the subclass that composes it, so
    # neither is an unexamined contract when the cap is reached.
    candidates = [c for c in _sweep_order(_production_contracts(surfaces.values()))
                  if _has_entry_point(c)
                  and getattr(c, "kind", "") in ("", "contract")]
    roots = tuple(c.name for c in candidates[:_MAX_PROTOCOL_COMPOSITION])
    # A base class is not an unexamined target: its code runs inside the
    # subclass that composes it, so only an independent contract the cap left
    # out is a gap worth naming.
    composed = set(roots)
    for name in roots:
        pending = [name]
        while pending:
            surface = surfaces.get(pending.pop())
            for base in getattr(surface, "bases", ()) if surface else ():
                base_name = str(base).split(".")[-1]
                if base_name not in composed:
                    composed.add(base_name)
                    pending.append(base_name)
    omitted = tuple(c.name for c in candidates[_MAX_PROTOCOL_COMPOSITION:]
                    if c.name not in composed)
    return roots, omitted


def _run_source_sweep(config, result, files, contracts, surface_source, ast_reason):
    """Run the sweep and say which front end produced its model.

    The sweep used to accept ``ast_reason`` and drop it, so a caller who asked for
    the compiler AST and got the lexer read a verdict that did not say so -- the
    same class of defect as a coverage claim with no denominator. Every return
    path of the sweep now carries the reason.
    """
    swept = _run_source_sweep_body(
        config, result, files, contracts, surface_source, ast_reason)
    if ast_reason and not any(ast_reason in r for r in (swept.reasons or [])):
        swept.reasons = [ast_reason] + list(swept.reasons or [])
    return swept


def _run_source_sweep_body(config, result, files, contracts, surface_source, ast_reason):
    """Screen every production contract, never report one contract's clean as the tree's.

    A default ``pipeline --source`` used to model a single "best" contract and
    return NO_VIOLATION, even when a sibling contract in the same file was
    vulnerable. A clean result over an unexamined sibling is a false clean, so
    the sweep screens each contract and returns the first reproduction, else the
    first incomplete result, and only NO_VIOLATION when every contract was
    screened and clean within the bound.
    """
    all_production = _sweep_order(_production_contracts(contracts))
    # A contract with no externally callable function (a base class, a library,
    # an abstract storage layout) has nothing an unprivileged attacker can call.
    # Screening it produced UNMODELLED and that verdict then outranked a real
    # contract's screened result -- a modellable tree reported as unmodelled.
    # Its code is still analysed: it is inherited by the contract that is
    # screened, so skipping the frame loses no statement.
    production = [c for c in all_production if _has_entry_point(c)]
    skipped = [c.name for c in all_production if not _has_entry_point(c)]
    if not production:
        result.status = "UNMODELLED"
        result.reasons = [
            "no production contract exposes an externally callable function"
            + (f" ({', '.join(skipped)} carry no entry point)" if skipped else "")]
        _stage(result, "sweep", "UNMODELLED", result.reasons[0])
        return result
    names = [c.name for c in production]
    if len(production) > _SWEEP_CAP:
        chosen = _pick_contract(contracts, "")
        if chosen is None:
            result.status = "UNMODELLED"
            result.reasons = ["no production contract could be modelled"]
            return result
        child = run_source_pipeline(_replace(config, contract_name=chosen.name))
        if child.status == "NO_VIOLATION":
            child.status = "INCOMPLETE"
            child.reasons = [
                f"{len(production)} production contracts were recovered but only "
                f"{chosen.name} was screened; a clean result over the others is "
                f"unproven. Select one with --contract (e.g. {names[0]})."
            ] + child.reasons
        return child
    children = []
    deadline = (time.monotonic() + config.time_budget
                if config.time_budget > 0 else None)
    for surface in production:
        if getattr(surface, "kind", "") == "interface":
            continue
        if deadline is not None and time.monotonic() >= deadline:
            reason = (
                f"time budget {config.time_budget}s exhausted after screening "
                f"{len(children)} of {len(production)} contract(s); the remaining "
                f"contracts are unexamined")
            if children:
                chosen_name, chosen = children[-1]
                if chosen.status == "NO_VIOLATION":
                    chosen.status = "INCOMPLETE"
                chosen.reasons = [reason] + chosen.reasons
                _stage(chosen, "sweep", "INCOMPLETE", reason)
                return chosen
            result.status = "INCOMPLETE"
            result.reasons = [reason]
            _stage(result, "sweep", "INCOMPLETE", reason)
            return result
        remaining = (deadline - time.monotonic()) if deadline is not None else 0.0
        child = run_source_pipeline(_replace(
            config, contract_name=surface.name,
            time_budget=max(0.0, remaining) if deadline is not None else 0.0))
        children.append((surface.name, child))
        if child.status in _FOUND_STATUSES:
            child.reasons = [
                f"source sweep screened {len(children)} of {len(production)} "
                f"contract(s) and reproduced a witness in {surface.name}"
            ] + child.reasons
            return child
    if not children:
        result.status = "UNMODELLED"
        result.reasons = ["no production contract could be modelled"]
        return result
    chosen_name, chosen = next(
        ((n, r) for n, r in children if r.status != "NO_VIOLATION"),
        children[0])
    screened = ", ".join(n for n, _ in children)
    if (config.compose_on_miss and not config.protocol and len(children) >= 2
            and chosen.status not in _FOUND_STATUSES):
        composed = _composed_on_miss(config, screened)
        if composed is not None and composed.status in _FOUND_STATUSES:
            composed.reasons = [
                f"a per-contract sweep of {len(children)} contract(s) found "
                f"nothing; the composed model reproduced a cross-contract "
                f"relation, which no single-contract model can express"
            ] + composed.reasons
            return composed
        if composed is not None:
            chosen.reasons.append(
                f"the composed model was also searched (verdict {composed.status})"
                + (f": {composed.reasons[0]}" if composed.reasons else "")
                + "; a relation spanning two contracts is only visible there")
        else:
            chosen.reasons.append(
                "the composed model was not searched (its budget was spent); a "
                "relation spanning two contracts is invisible to this sweep")
    chosen.reasons = [
        f"source sweep screened {len(children)} contract(s): {screened}"
        + (f"; skipped {', '.join(skipped)} (no externally callable function, "
           f"analysed through the contract that inherits it)" if skipped else "")
    ] + chosen.reasons
    if chosen.status == "NO_VIOLATION":
        chosen.reasons.insert(
            0, "every screened contract was clean within the model bound "
               "(a bounded negative, not a proof of safety)")
    return chosen


def _composed_on_miss(config: "PipelineConfig", screened: str) -> Any:
    """Search the composed surface once, inside its own budget.

    The sweep models one contract at a time, so a factory's child, a token a bank
    holds and a callback into the caller do not exist in it. This is the second
    question, asked only when the first found nothing, and it keeps its own bound.
    """
    budget = getattr(config, "compose_budget", 0.0) or 0.0
    if budget <= 0:
        return None
    started = time.monotonic()
    try:
        composed = run_source_pipeline(_replace(
            config, protocol=True, contract_name="", time_budget=budget))
    except Exception:  # noqa: BLE001 -- an escalation must not sink the sweep
        return None
    if time.monotonic() - started > budget * 1.5:
        return None
    return composed


def _source_identity_component(files: dict[str, str], component: str,
                               path: str) -> ExecutionTarget:
    digest = hashlib.sha256(
        json.dumps(files, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    return ExecutionTarget(
        name=component,
        repository=f"local:{Path(path).expanduser().resolve()}",
        commit=digest,
    )


def _source_identity_name(files: dict[str, str], name: str, path: str) -> ExecutionTarget:
    return _source_identity_component(files, f"ingest:{name}", path)


def _source_identity(files: dict[str, str], contract, path: str) -> ExecutionTarget:
    return _source_identity_name(files, contract.name, path)


def _certificate_truncation(cert, config) -> str:
    """A reason the search did not cover the requested depth, or ``""``.

    A clean result over a search that stopped early is a false clean. The
    certifier states its own bound; the pipeline must carry that bound into the
    verdict instead of printing NO_VIOLATION over an unfinished search.
    """
    reason = str(getattr(cert, "truncated_reason", "") or "")
    reached = getattr(cert, "complete_to_depth", None)
    complete = getattr(cert, "complete_for_all_depths", None)
    if reason:
        return (f"search truncated before the requested depth {config.max_depth}: "
                f"{reason}. A clean result over an incomplete search is not a "
                f"clean target")
    if complete is False and reached is not None and reached < config.max_depth:
        return (f"search complete only to depth {reached}, not {config.max_depth}; "
                f"a clean result over an incomplete search is not a clean target")
    return ""


class _PortfolioCertificate:
    """A certificate-shaped view of the portfolio's counterexamples."""

    def __init__(self, violations: list[dict]):
        self.violations = violations
        self.broke = bool(violations)
        self.truncated_reason = ""
        self.complete_to_depth = None
        self.complete_for_all_depths = None


def _plan_escalation(result: "PipelineResult", target: Any, config: "PipelineConfig") -> Any:
    """Escalate a bounded negative to failure-directed planning (``plan``).

    The exhaustive certifier and the portfolio both search *forwards*: every
    operation, actor and parameter value at every step. That is what makes them
    complete inside their bound, and it is also why a deep ordered lifecycle is
    unreachable inside a benchmark budget. Planning runs the same model backwards
    from the guard it refused on. It is opt-in because it spends a per-attempt
    cost over the whole model, and a plan is a candidate until ``certify_path``
    proves it, so an unproven plan is recorded as one and changes no verdict.
    """
    if not config.plan:
        return None
    from .discovery.certify import certify_planned

    try:
        cert = certify_planned(
            target, goals=tuple(config.plan_goals),
            max_depth=config.plan_depth, attempts_cap=config.plan_attempts,
            time_budget=config.plan_time_budget)
    except Exception as exc:  # noqa: BLE001 -- a lead stage must not sink the run
        result.plan = {"status": "ERROR",
                       "detail": f"{type(exc).__name__}: {exc}"}
        _stage(result, "plan", "ERROR", result.plan["detail"])
        return None
    result.plan = {
        "proven": cert.proven,
        "invariant": cert.invariant_id,
        "reason": cert.reason,
        "bound": dict(cert.bound or {}),
        "diagnostics": list(getattr(cert, "diagnostics", []) or []),
        "witness": [{"action": s.action, "actor": s.actor,
                     "params": dict(s.params),
                     "target_contract": s.target_contract}
                    for s in cert.witness],
    }
    _stage(result, "plan", "CERTIFIED" if cert.proven else "NO_PLAN",
           cert.reason, result.plan)
    if not cert.proven:
        return None
    # A certificate-shaped view, so the run continues through the same
    # downstream stages (price, verify, finding) as any other witness.
    return _PortfolioCertificate([{
        "invariant_id": cert.invariant_id,
        "minimal_sequence": [s.to_dict() for s in cert.witness],
        "reachable_by_attacker": bool(cert.witness)
        and cert.witness[-1].actor == (config.actor or "attacker"),
        "reason": cert.reason,
    }])


def _bmc_should_escalate(cert, config) -> bool:
    """Whether the solver should be asked, before the beam.

    Two cases, and both are honest. A **truncated** enumeration proved nothing
    past its budget, so the solver gets the first chance. A **complete but
    shallow** enumeration proved only up to ``max_depth`` -- a deep ordered
    lifecycle that needs twelve steps is a bounded negative at depth six, not a
    safe target -- so the solver is asked at ``bmc_depth`` too. A certificate
    that already broke needs no escalation, and a run whose proven depth already
    reaches ``bmc_depth`` has nothing left to ask.
    """
    if getattr(cert, "broke", False):
        return False
    depth = int(getattr(config, "bmc_depth", 0) or 0)
    if depth <= 0:
        return False
    if _certificate_truncation(cert, config):
        return True
    if not getattr(config, "bmc_complete", True):
        return False
    proven = getattr(cert, "complete_to_depth", None)
    if getattr(cert, "complete_for_all_depths", False):
        return False
    return proven is not None and proven < depth


def _bmc_escalation(result: "PipelineResult", target: Any,
                    config: "PipelineConfig", cert: Any) -> Any:
    """Solve a deep witness symbolically before the beam spends its budget.

    The certifier enumerates ``branching ** depth``, so an ordered lifecycle that
    needs a dozen steps is out of reach however large the budget. ``assure bmc``
    solves the same model at a deeper bound and **replays** any symbolic witness
    on the concrete target, so a witness is accepted only when the target's own
    predicate breaks on it. It runs first -- on a truncated enumeration and on a
    complete-but-shallow one alike (see ``_bmc_should_escalate``) -- and it is
    cheap enough to try first: a 13-step witness solved and replayed in 0.8 s
    where the enumeration could not reach it at all, and a depth-1 authorization
    break in under 0.1 s. It expresses five families (conservation,
    authorization, cap, ether solvency and a composed token solvency); a family
    outside them is ``UNSUPPORTED`` with the ids named, never a clean result.
    """
    if not _bmc_should_escalate(cert, config):
        return None
    from .assurance.source_bmc import escalate

    depth = max(config.max_depth, getattr(config, "bmc_depth", config.max_depth))
    try:
        outcome = escalate(target, depth=depth,
                           time_budget=getattr(config, "bmc_time_budget", 20.0))
    except Exception as exc:  # noqa: BLE001 -- a lead stage must not sink the run
        result.bmc = {"verdict": "ERROR",
                      "reason": f"{type(exc).__name__}: {exc}"}
        _stage(result, "bmc", "ERROR", result.bmc["reason"])
        return None
    result.bmc = outcome.to_dict()
    _stage(result, "bmc", "CERTIFIED" if outcome.found else outcome.verdict,
           outcome.line(), result.bmc)
    if not outcome.found:
        return None
    steps = []
    for raw in outcome.witness.get("steps", ()):
        action = str(raw.get("action", ""))
        steps.append({
            "index": int(raw.get("index", len(steps))),
            "actor": str(raw.get("actor", "")),
            "action": action,
            "params": dict(raw.get("params") or {}),
            "target_contract": action.split(".", 1)[0] if "." in action else "",
            "expected_effect": "",
        })
    return _PortfolioCertificate([{
        "invariant_id": outcome.invariant_id,
        "minimal_sequence": steps,
        "reachable_by_attacker": bool(steps)
        and steps[-1]["actor"] == (config.actor or "attacker"),
        "reason": outcome.reason,
    }])


def _portfolio_key(target: Any, cfg: Any) -> str:
    """A stable key over the model and every portfolio knob that changes a result.

    The portfolio is a deterministic pure-Python search over the model (no tool
    and no network), so an identical key means an identical answer. A wall-clock
    budget is deliberately excluded from the key and disables the cache instead:
    a clocked search is not deterministic, so it must not be remembered.
    """
    from .assurance.certify import CertifyConfig
    from .assurance.incremental import target_fingerprint

    base = target_fingerprint(target, CertifyConfig(
        max_depth=getattr(cfg, "directed_depth", 3),
        max_sequences=getattr(cfg, "certify_max_sequences", 200_000),
        actor=getattr(cfg, "actor", "attacker"),
        actor_filter=tuple(getattr(cfg, "actor_filter", ()) or ())))
    payload = {
        "schema": 1,
        "target": base,
        "strategies": list(getattr(cfg, "strategies", ())),
        "strategy_order": list(getattr(cfg, "strategy_order", ()) or ()),
        "adaptive_depth": getattr(cfg, "adaptive_depth", 0),
        "guided_depth": getattr(cfg, "guided_depth", 0),
        "directed_depth": getattr(cfg, "directed_depth", 0),
        "certify_depth": getattr(cfg, "certify_depth", 0),
        "certify_max_sequences": getattr(cfg, "certify_max_sequences", 0),
        "corpus_sequences": getattr(cfg, "corpus_sequences", 0),
        "random_runs": getattr(cfg, "random_runs", 0),
        "seed": getattr(cfg, "seed", 0),
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()


def _portfolio_fallback(target, config, identity, cert, started=None, result=None):
    """A bounded guided search when the exhaustive bound truncated.

    The certifier is the only search allowed to say "no counterexample within
    depth N", but it stops when its sequence budget runs out. Before the run is
    called a bounded negative, the portfolio (adaptive, guided, corpus, random)
    gets one chance to find a witness the enumeration could not reach. A miss
    here is still INCOMPLETE, never clean.
    """
    if not _certificate_truncation(cert, config):
        return None
    if config.time_budget > 0 and started is not None:
        # The portfolio is deterministic and every strategy in it has a fixed
        # depth and sequence budget, so it is bounded -- but it is not free. A
        # run that has already spent its wall-clock budget does not start it;
        # a run with time left does, because the alternative is losing a witness
        # the enumeration could not reach for a reason unrelated to the code.
        if time.monotonic() - started >= config.time_budget:
            return None
    from .assurance import PortfolioConfig, run_portfolio
    from .assurance.portfolio import DIRECTED, STRATEGIES
    from .learning.bounty import learned_strategy_order

    # Under a wall-clock budget only the directed beam runs: it is the one
    # strategy built for an alphabet the enumeration cannot cover, and running
    # the other four as well is what turned a bounded fallback into an unbounded
    # overrun on the DAO's 250-symbol model.
    budgeted = config.time_budget > 0 and started is not None
    from .toolchain.enforce import self_test_authority

    depth = max(config.max_depth, 4)
    cfg = PortfolioConfig(
        seed=0,
        certify_depth=min(3, config.max_depth),
        certify_max_sequences=_scaled_sequence_budget(config, target),
        corpus_sequences=4000,
        random_runs=400,
        adaptive_depth=depth,
        guided_depth=depth + 1,
        price_findings=False,
        # The enumeration stopped at its sequence budget, so the one strategy
        # that spends a beam on attack-shaped paths gets its chance here.
        strategies=(DIRECTED,) if budgeted else STRATEGIES + (DIRECTED,),
        # A bounty outcome may say where money was actually made; it can only
        # reorder, never drop a strategy (see `learning.bounty`).
        strategy_order=learned_strategy_order(
            (DIRECTED,) if budgeted else STRATEGIES + (DIRECTED,)),
        directed_depth=depth,
        # The beam is the only strategy that runs under a budget, so it must
        # respect it: without a clock it expanded a 9-operation callback target
        # past the operator's whole budget and reported nothing.
        directed_time_budget=(max(1.0, config.time_budget
                                  - (time.monotonic() - started))
                              if budgeted else None),
        # The fallback runs an open-ended set of strategies over the same wide
        # alphabet the enumeration could not cover; without a clock it does not
        # finish either. The remaining budget is what it gets.
        time_budget=(max(1.0, config.time_budget - (time.monotonic() - started))
                     if budgeted else 0.0),
    )
    cache_path: Optional[Path] = None
    cache_key = ""
    if not budgeted:
        # A clocked search is not deterministic, so it is never remembered; an
        # unclocked one is, because an identical model and identical knobs always
        # produce the identical answer.
        root = _certificate_cache_dir()
        if root:
            try:
                cache_key = _portfolio_key(target, cfg)
            except Exception:  # noqa: BLE001 -- an unkeyable target is not cached
                cache_key = ""
        if cache_key:
            cache_path = Path(root) / "portfolio" / f"{cache_key}.json"
            try:
                stored = json.loads(cache_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                stored = None
            if isinstance(stored, dict) and stored.get("key") == cache_key:
                cached = list(stored.get("violations") or [])
                if result is not None:
                    _stage(result, "portfolio", "CACHED",
                           f"portfolio result served from cache "
                           f"({len(cached)} counterexample(s), key {cache_key[:12]})",
                           {"key": cache_key, "violations": len(cached)})
                return _PortfolioCertificate(cached) if cached else None
    try:
        if config.compatibility is not None:
            with _guard(config.compatibility, identity):
                res = run_portfolio(target, cfg)
        else:
            with self_test_authority("source-pipeline-portfolio"):
                res = run_portfolio(target, cfg)
    except Exception:  # noqa: BLE001 -- a fallback that fails is not a verdict
        return None
    violations = list(getattr(res, "violations", ()) or ())
    if cache_path is not None:
        try:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            cache_path.write_text(json.dumps(
                {"schema": 1, "key": cache_key, "violations": violations},
                default=str), encoding="utf-8")
        except OSError:  # a cache that cannot write is not a verdict
            pass
    if not violations:
        return None
    return _PortfolioCertificate(violations)


_SOLVENCY_MARKERS = ("solvency:",)


def _attack_step_dict(step: AttackStep) -> dict:
    return {"index": step.index, "actor": step.actor, "action": step.action,
            "params": dict(step.params), "target_contract": step.target_contract,
            "expected_effect": step.expected_effect}


def _profit_extension(target, violation, steps, priced):
    """Extend a zero-gain solvency witness to a victim-funded draining one.

    A minimal ``solvency``/``ether:solvency`` witness can break the invariant with
    the actor merely breaking even (deposit, then a value-out op that never debits).
    That is a real insolvency but not a theft, and an independent reviewer rightly
    rejects it for "no attacker gain". When such a witness prices with no gain, build
    the natural draining sequence -- another actor funds the contract, then the
    value-moving step is repeated by the attacker -- and accept it only if the
    universal value engine *replays it and prices a gain*. The PoC still runs on the
    real target and guarded control, so this only improves the witness; it can never
    fabricate one. Returns ``(steps, priced)`` or ``None``.
    """
    inv = str(violation.get("invariant_id", ""))
    if not any(marker in inv for marker in _SOLVENCY_MARKERS):
        return None
    if priced.get("attacker_profit", 0) or priced.get("victim_loss", 0):
        return None
    if not steps:
        return None
    prefix = steps[-1].action.split(".", 1)[0] if "." in steps[-1].action else ""
    ops = [op for op in target.ops() if getattr(op, "param_domain", None)]
    payable = [op for op in ops if "__value__" in (op.param_domain or {})
               and (not prefix or op.name.startswith(prefix + "."))]
    if not payable:
        return None
    fund_op = payable[0]
    victims = sorted({a for a in (getattr(fund_op, "actors", []) or [])
                      if a != "attacker"})
    if not victims:
        return None
    victim = victims[0]
    raw = [v for v in (fund_op.param_domain.get("__value__") or [])
           if isinstance(v, int) and v > 0]
    magnitudes = sorted({max(raw) if raw else 100, 100, 1000, 10_000})
    last = steps[-1]
    best = None
    for magnitude in magnitudes:
        for repeat in (1, 2):
            fund = AttackStep(index=0, actor=victim, action=fund_op.name,
                              params={"__value__": magnitude},
                              target_contract=last.target_contract)
            body = list(steps) + [_replace(last, index=last.index) for _ in range(repeat)]
            extended = [fund] + [_replace(step, index=i + 1) for i, step in enumerate(body)]
            try:
                replay = analyse(target, extended, invariant_id=inv).to_dict()
            except Exception:  # noqa: BLE001 -- a refinement must never sink the run
                continue
            profit = int(replay.get("attacker_profit", 0) or 0)
            loss = int(replay.get("victim_loss", 0) or 0)
            if profit <= 0 and loss <= 0:
                continue
            score = (profit, loss)
            if best is None or score > best[0]:
                best = (score, extended, replay)
    if best is None:
        return None
    return best[1], best[2]


def _best_violation(cert, target, *,
                    prefer_renderable: bool = False) -> tuple[dict, list[AttackStep], dict]:
    """Pick the violation with the strongest priced consequence, deterministically.

    Ordered by: whether a PoC will render an impact-bearing witness (only when
    ``prefer_renderable``), financial impact, an authorization break, whether the
    attacker triggers the break, the attacker's profit, the victim's loss, and
    finally the shortest sequence.
    """
    best = None
    for violation in cert.violations:
        steps = [AttackStep(**step) for step in violation.get("minimal_sequence", [])]
        if not steps:
            continue
        try:
            priced = analyse(
                target, steps, invariant_id=violation.get("invariant_id", "")).to_dict()
        except Exception as exc:  # noqa: BLE001 -- pricing is not a gate
            priced = {"error": f"{type(exc).__name__}: {exc}"}
        # The attacker must *trigger* the break: a witness whose last step is
        # another account's is a true bug but not the attack, and it used to win
        # on a higher ``victim_loss``.
        triggered = 1 if steps[-1].actor == "attacker" else 0
        invariant_id = str(violation.get("invariant_id", ""))
        impact = 1 if priced.get("financial_impact_established") else 0
        # When a PoC will be rendered, prefer a witness whose invariant pocgen can
        # actually render *and* that carries impact (or an authorization break): an
        # unrenderable invariant (`share-price-never-falls`) yields `UNSUPPORTED`,
        # so the reviewer gets no real guarded-control run and must reject, while a
        # renderable impact witness (`ether:solvency:<mapping>`) is reproducible with
        # a control. It is a preference, never a gate: a non-impact or unrenderable
        # witness still wins when no better one exists.
        renderable_impact = 0
        if prefer_renderable and (impact or "authorization:" in invariant_id):
            try:
                from .pocgen import is_renderable

                renderable_impact = 1 if is_renderable(invariant_id) else 0
            except Exception:  # noqa: BLE001 -- a preference must not sink the run
                renderable_impact = 0
        score = (
            renderable_impact,
            impact,
            1 if invariant_id.startswith("authorization:") else 0,
            triggered,
            int(priced.get("attacker_profit", 0) or 0),
            int(priced.get("victim_loss", 0) or 0),
            int(priced.get("value_created", 0) or 0),
            -len(steps),
        )
        candidate = (score, violation, steps, priced)
        if best is None or candidate[0] > best[0]:
            best = candidate
    if best is None:
        return {}, [], {}
    violation, steps, priced = best[1], best[2], best[3]
    if prefer_renderable:
        extension = _profit_extension(target, violation, steps, priced)
        if extension is not None:
            ext_steps, ext_priced = extension
            violation = dict(violation,
                             minimal_sequence=[_attack_step_dict(s) for s in ext_steps])
            return violation, ext_steps, ext_priced
    return violation, steps, priced


def _protocol_steps(steps: list[AttackStep], surfaces: dict[str, Any]) -> list[AttackStep]:
    """Name the owning contract on each step, not the composed target."""
    out: list[AttackStep] = []
    for step in steps:
        owner = step.target_contract
        if "." in step.action:
            prefix = step.action.split(".", 1)[0]
            if prefix in surfaces:
                owner = prefix
        out.append(_replace(step, target_contract=owner))
    return out


def _protocol_source_trace(surfaces: dict[str, Any], steps: list[AttackStep],
                           source_path: str) -> list[dict]:
    """Map protocol steps to the contract that owns each called function."""
    from .witness import source_trace

    frames: list[dict] = []
    for step in steps:
        name = step.target_contract
        action = step.action
        if "." in action:
            prefix = action.split(".", 1)[0]
            if prefix in surfaces:
                # The certifier records the composed target's name in
                # ``target_contract``; the operation prefix is the owning
                # contract and is the stronger fact for a source trace.
                name = prefix
        surface = surfaces.get(name) if name else (
            next(iter(surfaces.values())) if len(surfaces) == 1 else None)
        if surface is None:
            frames.append({
                "index": len(frames), "actor": step.actor, "action": step.action,
                "params": dict(step.params), "contract": name or "",
                "function": "", "file": source_path, "line": 0, "snippet": "",
                "mapped": False, "reason": "no contract named by the protocol step",
            })
            continue
        try:
            mapped = source_trace(surface, [step], source_path=surface.path or source_path)
        except Exception as exc:  # noqa: BLE001 -- a trace failure is not a finding
            frames.append({
                "index": len(frames), "actor": step.actor, "action": step.action,
                "params": dict(step.params), "contract": surface.name,
                "function": "", "file": surface.path or source_path, "line": 0,
                "snippet": "", "mapped": False,
                "reason": f"source trace failed: {type(exc).__name__}: {exc}",
            })
            continue
        for frame in mapped:
            frames.append(_replace(frame, index=len(frames)).to_dict())
    return frames


def _vendored_surface(surfaces: dict[str, Any]):
    """A predicate naming the vendored dependency implementations.

    A vendored library (``vendor/npm/@aave/core-v3/...``) is not the program's
    attack surface: an attacker calls the target, not the pool it deposits into.
    Composing it both explodes the alphabet and misstates what is in scope, so
    the composition stops at it and the call stays a named, unresolved link.
    """
    return lambda name: _is_vendored_path(
        getattr(surfaces.get(name), "path", "") or "")


def _run_protocol_source_pipeline(
    config: PipelineConfig,
    result: PipelineResult,
    files: dict[str, str],
    contracts: tuple[Any, ...],
    surface_source: str,
    ast_reason: str,
    roots: tuple[str, ...] | None = None,
) -> PipelineResult:
    """The source loop over a composed protocol, not one contract at a time.

    The composition is explicit: every recovered contract is a sub-state, and a
    call is resolved through a declared or source-inferred link. A call the
    composition cannot resolve is a gap and is never treated as a no-op. The
    result is still a model-level reproduction; a Foundry PoC is rendered from
    the same witness when possible.
    """
    _started = time.monotonic()
    from .assurance.certify import certify
    from .ingest.protocol import build_protocol
    from .toolchain.enforce import CompatibilityError, self_test_authority

    surfaces = _contract_registry(contracts)
    # The compiler emits only the target's import closure, and a protocol's
    # call-side contracts are usually reached through an *interface* the target
    # imports, never the implementation (``DepositPool`` imports
    # ``IDistributor``; ``DistributorV2`` is never compiled). Compose from the
    # whole recovered tree, with the AST surface winning where the compiler
    # produced one, and bound the closure so the search stays enumerable.
    for name, surface in _contract_registry(_source_contracts(files)).items():
        surfaces.setdefault(name, surface)
    protocol_name = config.contract_name or "protocol"
    identity = _source_identity_component(
        files, f"ingest:{protocol_name}", config.source_path)
    # A named target is composed with its link closure, not every sibling in the
    # tree, so an unrelated contract cannot inflate the search or the alphabet.
    if roots is None:
        roots = (config.contract_name,) if config.contract_name in surfaces else ()
    omitted: tuple[str, ...] = ()
    if not roots:
        roots, omitted = _protocol_roots(surfaces)
    # The bases and libraries the tree imports are a declaration source: read
    # for inheritance and constants, never composed as targets.
    from .ingest.import_resolve import resolve_tree
    declarations, _dep_gaps = resolve_tree(config.source_path)
    try:
        if config.compatibility is not None:
            with _guard(config.compatibility, identity):
                target, report = build_protocol(
                    surfaces, infer_links=config.protocol_infer_links,
                    name=protocol_name, roots=roots,
                    max_contracts=config.protocol_max_contracts,
                    skip=_vendored_surface(surfaces),
                    declarations=declarations,
                    assumed_tokens=_assumed_token_names(surfaces))
        else:
            with self_test_authority("source-pipeline-protocol"):
                target, report = build_protocol(
                    surfaces, infer_links=config.protocol_infer_links,
                    name=protocol_name, roots=roots,
                    max_contracts=config.protocol_max_contracts,
                    skip=_vendored_surface(surfaces),
                    declarations=declarations,
                    assumed_tokens=_assumed_token_names(surfaces))
    except CompatibilityError as exc:
        result.status = "BLOCKED"
        result.reasons = [str(exc)]
        _stage(result, "model", "BLOCKED", str(exc))
        return result
    except Exception as exc:  # noqa: BLE001
        result.status = "ERROR"
        result.reasons = [f"{type(exc).__name__}: {exc}"]
        _stage(result, "model", "ERROR", result.reasons[0])
        return result

    _apply_model_config(target, config)
    model_coverage = dict(report.model_coverage or {})
    result.model_coverage = model_coverage
    modelled = [f"{name}.{op}"
                for name, sub in report.contracts.items()
                for op in sub.modelled_ops]
    model_status = ("UNMODELLED" if not modelled else
                    "INCOMPLETE" if not model_coverage.get("complete", True) else
                    "CERTIFIED")
    # The verifier drives ``fresh_instance`` through the same compatibility
    # authority as the composer; the composed name must therefore match the
    # identity that authority granted, or a nested run is blocked.
    target.name = identity.name
    result.target = identity.name
    result.identity = identity.to_dict()
    result.model = {
        "status": model_status,
        "contract": target.name,
        "protocol": report.to_dict(),
        "source_bound": False,
        "binding": {"source": "local", "path": config.source_path,
                    "surface_source": surface_source,
                    "repository": identity.repository, "commit": identity.commit},
        "model_coverage": model_coverage,
        "reasons": ([ast_reason] if ast_reason else [])
        + ([_unresolved_note(report)] if _unresolved_note(report) else [])
        + ([f"{len(omitted)} contract(s) with an entry point were not "
            f"composed: {', '.join(omitted[:5])}"] if omitted else []),
    }
    _stage(result, "coverage",
           "COMPLETE" if model_coverage.get("complete") else "INCOMPLETE",
           (f"{model_coverage.get('summary', {}).get('modelled_functions', 0)}/"
            f"{model_coverage.get('summary', {}).get('reachable_functions', 0)} "
            f"reachable functions modelled across {len(report.contracts)} contract(s); "
            f"{model_coverage.get('summary', {}).get('gaps', 0)} gap(s)"),
           model_coverage)
    _stage(result, "model", model_status,
           f"{target.name}: {len(modelled)} modelled operation(s) across "
           f"{len(report.contracts)} contract(s) via {surface_source}"
           + (f" ({ast_reason})" if ast_reason else "")
           + (f" ({_unresolved_note(report)})" if _unresolved_note(report) else "")
           + (f"; composition rooted at {len(roots)} contract(s), "
              f"{len(omitted)} more left out" if omitted else ""),
           result.model)
    if not modelled:
        result.status = "UNMODELLED"
        result.reasons = ["no externally callable operation could be modelled"]
        return result

    if config.financial:
        try:
            from .financial import STRESS_MODEL_FOR, detect_surface
            from .financial.stress import FINANCIAL_MODELS, stress_model

            found: list[dict] = []
            for name, surface in surfaces.items():
                for pattern in detect_surface(surface):
                    lead = pattern.to_dict()
                    # The numbers a price needs are the operator's to declare, so
                    # the lead names exactly which ones are missing rather than
                    # inventing a rate the source does not state.
                    lead["needs"] = list(stress_model(
                        {"model": STRESS_MODEL_FOR[pattern.kind]}).missing)
                    found.append(lead)
            result.financial = {
                "leads": found,
                "models": list(FINANCIAL_MODELS),
                "contracts_read": len(surfaces),
            }
            _stage(result, "financial", "LEADS" if found else "NO_LEADS",
                   f"{len(found)} financial-model lead(s) across "
                   f"{len(surfaces)} contract(s)", result.financial)
        except Exception as exc:  # noqa: BLE001 -- a lead stage must not sink the run
            result.financial = {"status": "ERROR",
                                "detail": f"{type(exc).__name__}: {exc}"}
            _stage(result, "financial", "ERROR", result.financial["detail"])

    if config.flash:
        try:
            from .value.flash import flash_bundles as _flash

            # The same model the certifier searched, now funded: a capital-gated
            # attack is invisible to a search that measures profit against the
            # attacker's own wallet.
            flash_report = _flash(target, depth=4)
            result.flash = flash_report.to_dict()
            _stage(result, "flash", flash_report.status,
                   (f"own capital {flash_report.own_capital}, borrowed "
                    f"{flash_report.best.borrowed if flash_report.best else 0}, "
                    f"net {flash_report.best.net if flash_report.best else 0} of a "
                    f"{flash_report.backing} backing"),
                   result.flash)
        except Exception as exc:  # noqa: BLE001 -- a lead stage must not sink the run
            result.flash = {"status": "ERROR",
                            "detail": f"{type(exc).__name__}: {exc}"}
            _stage(result, "flash", "ERROR", result.flash["detail"])

    if config.manipulation:
        try:
            from .manipulation import build_plan, compose_chains, match_contract

            targets = []
            all_surfaces = tuple(surfaces.values())
            for name, surface in surfaces.items():
                man_report = match_contract(surface, surfaces=all_surfaces)
                plan = build_plan(man_report, compose_chains(man_report))
                targets.append(plan.to_dict())
            from .manipulation.model import (
                contracts_from_source, model_contracts, run_model_targets,
            )

            control_surfaces = (contracts_from_source(config.control_source)
                                if config.control_source else None)
            models = []
            for name in surfaces:
                target_model = model_contracts(all_surfaces, contract=name)
                control = None
                if control_surfaces is not None:
                    control = model_contracts(
                        control_surfaces,
                        contract=config.control_contract or name)
                models.append(run_model_targets(target_model, control).to_dict())
            result.manipulation = {
                "mode": "protocol",
                "targets": targets,
                "models": models,
                "leads": sum(len(t["leads"]) for t in targets),
                "chains": sum(len(t["chains"]) for t in targets),
            }
            _stage(result, "manipulation",
                   "LEADS" if result.manipulation["leads"] else "NO_LEADS",
                   f"{result.manipulation['leads']} lead(s) across "
                   f"{len(targets)} contract(s)", result.manipulation)
        except Exception as exc:  # noqa: BLE001 -- a lead stage must not sink the run
            result.manipulation = {"status": "ERROR",
                                   "detail": f"{type(exc).__name__}: {exc}"}
            _stage(result, "manipulation", "ERROR", result.manipulation["detail"])

    try:
        cert_cfg, conditioning = _conditioned_certify_config(config, target)
        if conditioning:
            result.conditioning = conditioning
        cert = certify(target, cert_cfg)
    except CompatibilityError as exc:
        result.status = "BLOCKED"
        result.reasons = [str(exc)]
        _stage(result, "certify", "BLOCKED", str(exc))
        return result
    except Exception as exc:  # noqa: BLE001
        result.status = "ERROR"
        result.reasons = [f"{type(exc).__name__}: {exc}"]
        _stage(result, "certify", "ERROR", result.reasons[0])
        return result

    if not cert.broke:
        solved = _bmc_escalation(result, target, config, cert)
        if solved is not None:
            cert = solved
    if not cert.broke:
        fallback = _portfolio_fallback(target, config, identity, cert,
                                       started=_started, result=result)
        if fallback is not None:
            cert = fallback
    if not cert.broke:
        planned = _plan_escalation(result, target, config)
        if planned is not None:
            cert = planned
    if cert.broke and config.patch:
        try:
            from .patch import control_for

            identity_dict = result.identity or {}
            # The same local-tree authority the model was built under: a source
            # run has no third-party record to bind, and the gate still decides.
            with self_test_authority("source-pipeline-patch"):
                outcome = control_for(
                    cert, target,
                    repository=str(identity_dict.get("repository", "")),
                    commit=str(identity_dict.get("commit", "")))
            result.patch = outcome.to_dict()
            _stage(result, "patch", outcome.status, outcome.reason, result.patch)
        except Exception as exc:  # noqa: BLE001 - a lead stage must not sink the run
            result.patch = {"status": "ERROR",
                            "detail": f"{type(exc).__name__}: {exc}"}
            _stage(result, "patch", "ERROR", result.patch["detail"])
    if config.derive_control and not config.control_source:
        _derive_control(result, target, tuple(contracts), config)
    if not cert.broke:
        if _belief_blocks_clean(result):
            detail = ("; ".join(result.belief.get("reasons", []))
                      or "no claim was actually tested")
            coverage = result.model_coverage or {}
            if coverage and not coverage.get("complete", True):
                summary = coverage.get("summary") or {}
                detail += (f"; model coverage {summary.get('modelled_functions', 0)}/"
                           f"{summary.get('reachable_functions', 0)} reachable functions, "
                           f"{summary.get('gaps', 0)} gap(s)")
            result.status = "INCOMPLETE"
            result.reasons = [f"belief is UNTESTED: {detail}; a clean search "
                              "is not a clean target"]
            _stage(result, "certify", "INCOMPLETE", result.reasons[0])
            return result
        report = result._completeness_report()
        if not report.admissible("NO_VIOLATION"):
            gaps = model_coverage.get("gaps") or []
            if gaps:
                reason = _coverage_gap_reason(model_coverage)
            else:
                reason = ("completeness gate open: "
                          + (report.reason or "a core dimension is not closed"))
            result.status = "INCOMPLETE"
            result.reasons = [reason]
            _stage(result, "certify", "INCOMPLETE", reason, report.to_dict())
            return result
        truncated = _certificate_truncation(cert, config)
        if truncated:
            result.status = "INCOMPLETE"
            result.reasons = [truncated]
            _stage(result, "certify", "INCOMPLETE", truncated)
            return result
        empty = _no_invariant(target)
        if empty:
            result.status = "INCOMPLETE"
            result.reasons = [empty]
            _stage(result, "certify", "INCOMPLETE", empty)
            return result
        if omitted:
            reason = (
                f"{len(roots)} contract(s) were composed but {len(omitted)} more "
                f"expose an entry point and were not (e.g. "
                f"{', '.join(omitted[:3])}); a clean search is not a clean tree. "
                "Select one with --contract")
            result.status = "INCOMPLETE"
            result.reasons = [reason]
            _stage(result, "certify", "INCOMPLETE", reason)
            return result
        result.status = "NO_VIOLATION"
        unavailable = ((result.provision or {}).get("ensure") or {}).get("unavailable") or []
        tail = ("; " + ", ".join(row["tool"] for row in unavailable) +
                " could not be installed, so no engine needing them ran"
                if unavailable else "")
        result.reasons = [f"no violation within depth {config.max_depth} over the "
                          "composed protocol model; this is a bound, not proof of "
                          f"safety{tail}"]
        _stage(result, "certify", "NO_VIOLATION", result.reasons[0])
        return result

    violation, steps, economic = _best_violation(cert, target, prefer_renderable=config.run_poc)
    steps = _protocol_steps(steps, surfaces)
    invariant_id = str(violation.get("invariant_id", ""))
    if not invariant_id or not steps:
        result.status = "ERROR"
        result.reasons = ["the certifier returned a proof without a usable witness"]
        _stage(result, "certify", "ERROR", result.reasons[0])
        return result
    result.invariant_id = invariant_id
    result.certificate = violation
    result.economic = economic
    result.source_trace = _protocol_source_trace(surfaces, steps, config.source_path)
    _stage(result, "certify", "CERTIFIED",
           f"{invariant_id}: {len(steps)} step(s); selected from "
           f"{len(cert.violations)} violation(s)", violation)
    _stage(result, "price",
           "PRICED" if economic.get("financial_impact_established") else "NO_IMPACT",
           _impact_line(economic)
           if economic.get("financial_impact_established") else
           "state changed but no tracked value movement", economic)

    control_factory = None
    control_target = None
    control_reason = ""
    # The witness names the vulnerable contract; a composed protocol has no
    # single configured name, and asking for a twin of "" reported
    # `NOT_FOUND: no recovered surface named ''`.
    witness_contract = next(
        (str(s.target_contract).split(":")[-1] for s in steps
         if getattr(s, "target_contract", "")), "")
    composed = sorted(getattr(target, "targets", {}) or {})
    control_source, control_contract_name = _discover_control(
        config, files,
        config.contract_name or witness_contract
        or (composed[0] if len(composed) == 1 else ""), result)
    if control_source:
        control_files = _read_source_files(control_source)
        control_surfaces = _contract_registry(_source_contracts(control_files))
        if not control_surfaces:
            control_reason = "the control source has no contract surface"
        else:
            control_roots: tuple[str, ...] = ()
            if (not control_contract_name and config.contract_name
                    and config.contract_name not in control_surfaces):
                # A supplied control file usually holds only the patched twin,
                # under its own name. Identify it by interface overlap with the
                # target rather than guessing, then rename it below so the
                # witness and the invariant id replay on the patched body.
                from .assurance.control import find_guarded_twin
                combined = dict(surfaces)
                for _name, _surface in control_surfaces.items():
                    combined.setdefault(_name, _surface)
                _auto = find_guarded_twin(combined, config.contract_name)
                if _auto.found:
                    control_contract_name = _auto.contract
            if (control_contract_name and config.contract_name
                    and control_contract_name != config.contract_name
                    and control_contract_name in control_surfaces):
                # A differently-named guarded twin (e.g. SafeBank for
                # VulnerableBank) is still a valid control. Rename it to the
                # target's name and drop the original vulnerable contract, so the
                # witness steps and the invariant id replay on the patched body.
                control_surfaces.pop(config.contract_name, None)
                fixed = _replace(control_surfaces.pop(control_contract_name),
                                 name=config.contract_name)
                control_surfaces[config.contract_name] = fixed
                control_roots = (config.contract_name,)
            elif config.contract_name in control_surfaces:
                control_roots = (config.contract_name,)
            try:
                control_target, _control_report = build_protocol(
                    control_surfaces, infer_links=config.protocol_infer_links,
                    name=control_contract_name or "protocol-control",
                    roots=control_roots, declarations=declarations,
                    assumed_tokens=_assumed_token_names(control_surfaces))
                control_target.name = identity.name
                _apply_model_config(control_target, config)
            except Exception as exc:  # noqa: BLE001
                control_reason = f"control synthesis failed: {type(exc).__name__}: {exc}"
            else:
                if _control_declares(
                        {i.inv_id for i in control_target.invariants()},
                        invariant_id, control_contract_name):
                    control_factory = control_target.fresh_instance
                else:
                    control_reason = (f"control does not declare {invariant_id}; "
                                      "it cannot discriminate this violation")
    if control_reason:
        result.reasons.append(control_reason)

    if config.run_poc:
        from .pocgen import execute_source_poc, render_protocol_poc

        if config.constructor_args:
            result.poc = {
                "status": "UNSUPPORTED",
                "detail": "protocol PoC requires per-contract constructor arguments; "
                          "supply a single-contract PoC or a deployment plan",
            }
            _stage(result, "poc", "UNSUPPORTED", result.poc["detail"])
        else:
            auto = result.auto_control or {}
            control_name = (str(auto.get("contract") or "")
                            if auto.get("status") == "FOUND" else "")
            if not control_name and control_contract_name:
                # An explicitly supplied twin is the control the operator asked
                # for. Rendering it is what makes the run prove the witness is
                # specific, instead of dropping the check when automatic
                # discovery finds no twin of its own.
                control_name = control_contract_name
            poc_files, poc_surfaces = _poc_sources_with_control(
                files, surfaces, control_source, control_name)
            if control_name and control_name not in poc_surfaces:
                result.reasons.append(
                    f"the guarded twin {control_name!r} could not be read into "
                    "the PoC; the control test is not rendered")
            elif control_name:
                result.reasons.append(
                    f"control twin {control_name!r} "
                    f"{_control_provenance(result)} and rendered into the PoC; "
                    "the guarded twin must reject it")
            seeds: dict[str, dict] = {}
            for _cn, _ct in getattr(target, "targets", {}).items():
                if getattr(_ct, "seed", None):
                    seeds[_cn] = dict(_ct.seed)
            if control_target is not None:
                for _cn, _ct in getattr(control_target, "targets", {}).items():
                    if getattr(_ct, "seed", None):
                        seeds[_cn] = dict(_ct.seed)
            candidate = render_protocol_poc(
                poc_files, poc_surfaces, steps, invariant_id,
                control_name=control_name, seeds=seeds,
                default_target=(config.contract_name or witness_contract or ""))
            if not candidate.rendered:
                result.poc = candidate.to_dict()
                _stage(result, "poc", candidate.status, candidate.reason,
                       candidate.to_dict())
            else:
                try:
                    with self_test_authority("source-pipeline-protocol-poc"):
                        poc_compat, poc_repo, poc_commit = _poc_gate(config, identity)
                        outcome = execute_source_poc(
                            candidate, compatibility=poc_compat,
                            target_component=identity.name,
                            repository=poc_repo, commit=poc_commit,
                            timeout=config.poc_timeout,
                            runner=getattr(config, "poc_runner", None),
                        )
                    _record_poc_source(result, candidate, outcome)
                    _stage(result, "poc", outcome.status, outcome.detail,
                           result.poc)
                    if outcome.control is not None:
                        # The guarded twin must reject the same witness: a control
                        # that reproduces means the test is not specific. The run
                        # is kept as evidence; ``execute_source_poc`` already
                        # executed it and folded its verdict into the status.
                        result.poc_control = outcome.control.as_dict()
                        _stage(result, "poc-control", outcome.control.status,
                               _control_stage_detail(outcome.control.status,
                                                     outcome.control.detail),
                               result.poc_control)
                except CompatibilityError as exc:
                    result.poc = {"status": "BLOCKED", "detail": str(exc)}
                    _stage(result, "poc", "BLOCKED", str(exc))
                except Exception as exc:  # noqa: BLE001
                    result.poc = {"status": "ERROR",
                                  "detail": f"{type(exc).__name__}: {exc}"}
                    _stage(result, "poc", "ERROR", result.poc["detail"])
    else:
        _stage(result, "poc", "SKIPPED", "run_poc is disabled")

    verifier = IndependentSequenceVerifier(
        target.fresh_instance,
        VerifyConfig(
            control_factory=control_factory,
            in_scope=config.in_scope,
            scope_reference=config.scope_reference,
            authorization_gate_passed=config.authorization_gate_passed,
            producer_engine=config.producer_engine,
            verifier_engine=_verifier_engine(config, result),
            # ``INDEPENDENTLY_VERIFIED`` means a *distinct* engine re-ran the
            # witness. A fresh instance of the declarative model is a re-run, not
            # an independent engine, so a model-only source pipeline (``--no-poc``,
            # or a PoC that never ran) stays REPRODUCED even when the sequence
            # reproduces and the control discriminates. Requiring it here, rather
            # than only under ``--require-independent-engine``, stops a scope
            # declaration alone from promoting an unrecorded engine to a
            # verified result.
            require_distinct_engine=True,
            require_distinct_semantics=True,
        ),
    )
    violation_obj = Violation(
        invariant_id=invariant_id, sequence=steps, minimal_sequence=steps,
        seed=0, actor_roles=sorted({s.actor for s in steps}),
        observed=(violation.get("trace") or [{}])[-1].get("state", {}),
        reachable_by_attacker=bool(violation.get("reachable_by_attacker", False)),
    )
    try:
        if config.compatibility is not None:
            with _guard(config.compatibility, identity):
                verified = verifier.verify(violation_obj, preconditions_satisfiable=True)
        else:
            with self_test_authority("source-pipeline-protocol-verify"):
                verified = verifier.verify(violation_obj, preconditions_satisfiable=True)
        result.verification = verified.to_dict()
        _stage(result, "verify", verified.disposition,
               "; ".join(verified.reasons) or verified.disposition,
               verified.to_dict())
    except Exception as exc:  # noqa: BLE001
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
        result.reasons.extend(result.verification.get("reasons", []))
    else:
        result.status = "CERTIFIED_LEAD"
        result.reasons.extend(result.verification.get("reasons", []))
        _stage(result, "finding", "SKIPPED",
               f"verifier disposition {disposition}: no finding written")
        return result

    store = EvidenceStore(config.evidence_root)
    evidence = store.put_json(
        {
            "pipeline": result.to_dict(),
            "source": {"path": config.source_path, "files": sorted(files),
                       "identity": identity.to_dict()},
            "protocol": report.to_dict(),
            "certificate": violation,
            "poc": result.poc,
            "economic": result.economic,
            "verification": result.verification,
            "model_coverage": model_coverage,
        },
        kind="protocol-source-reproduction",
        description=f"{invariant_id} in {target.name} from {config.source_path}",
        command=(f"blackheart pipeline --source {config.source_path} --protocol "
                 f"--max-depth {config.max_depth}"),
        metadata={"source": config.source_path, "protocol": target.name,
                  "invariant_id": invariant_id},
    )
    evidence_ids = [evidence.evidence_id]
    _stage(result, "evidence", "STORED", evidence.evidence_id,
           {"evidence_id": evidence.evidence_id, "sha256": evidence.sha256})

    if not config.write_finding:
        _stage(result, "finding", "SKIPPED", "write_finding is disabled")
        return result

    attestation, binding, _bound = _source_model_binding(result)
    model = VerifiedModel(
        status="CERTIFIED", attestation=attestation,
        binding={"source": "local", "path": config.source_path,
                 "repository": identity.repository, "commit": identity.commit,
                 **binding},
        contract=target.name, report=None, certificate=violation,
        target=target, source_bound=_source_model_binding(result)[2],
        model_coverage=model_coverage,
    )
    record = _make_record(config, model, steps, invariant_id, violation,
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
    _write_report_if_live(result, record, repo, config)
    return result



def _poc_gate(config: "PipelineConfig", identity) -> tuple:
    """The PoC inherits the current execution authority when no record is given.

    The model gate already runs under the installed authority; the PoC gate must
    too, or a local target can satisfy one and not the other. An explicit
    ``config.compatibility`` always wins.
    """
    from .toolchain.enforce import execution_authority

    if config.compatibility is not None:
        return config.compatibility, identity.repository, identity.commit
    authority = execution_authority()
    if authority is not None:
        return authority.record, authority.target.repository, ""
    return None, identity.repository, identity.commit


def _discover_control(config: PipelineConfig, files: dict[str, str],
                      contract_name: str, result: PipelineResult) -> tuple[str, str]:
    """The control to verify against: supplied, or discovered in the target's tree.

    Returns ``(control_source, control_contract)``; an empty source means no
    control was established, and the record keeps that gap. Discovery never
    invents a control: it selects a different implementation of the same
    interface (``assurance.control.find_guarded_twin``) or reports why not.
    """
    if config.control_source or not config.auto_control:
        return config.control_source, config.control_contract
    # Discovery runs once per result: a later stage reuses the record instead of
    # re-deciding, so a control found before the search is the one a witness is
    # verified against. A DEFERRED record is not a decision: it means the
    # vulnerable contract was not named yet, so discovery runs again once the
    # witness names it.
    if result.auto_control and result.auto_control.get("status") != "DEFERRED":
        if result.auto_control.get("status") == "FOUND":
            return config.source_path, str(result.auto_control.get("contract") or "")
        return "", ""
    if not contract_name:
        # A composed protocol target has no single contract name until its
        # witness names one. Asking `find_guarded_twin` now answered
        # `NOT_FOUND: no recovered surface named ''`, which reads as a defect.
        result.auto_control = {
            "status": "DEFERRED", "contract": "", "path": "", "rejected": [],
            "interface_overlap": 0.0,
            "reason": "the witness has not named a contract yet; the control is "
                      "discovered after the search",
        }
        _stage(result, "control", "DEFERRED", result.auto_control["reason"],
               result.auto_control)
        return "", ""
    from .assurance.control import find_guarded_twin

    auto = find_guarded_twin(_source_contracts(files), contract_name)
    result.auto_control = auto.to_dict()
    if auto.found:
        _stage(result, "control", "DISCOVERED", auto.reason, auto.to_dict())
        return config.source_path, auto.contract
    result.reasons.append(f"auto control {auto.status}: {auto.reason}")
    _stage(result, "control", auto.status, auto.reason, auto.to_dict())
    return "", ""


def _apply_model_config(target: Any, config: PipelineConfig) -> None:
    """Attach a declared seed and caller invariants to a built target."""
    if config.seed:
        # Overlay, never replace: the model already seeds declared initialisers
        # and inherited constants, and replacing them zeroed a divisor and
        # dropped the market the case names.
        apply_seed(target.seed, copy.deepcopy(config.seed))
    if not config.extra_invariants:
        return
    from .ingest.protocol import ProtocolTarget

    if isinstance(target, ProtocolTarget):
        contract = config.contract_name or next(iter(target.targets), "")
        for spec in config.extra_invariants:
            target.extra_invariants.append((contract, spec))
    else:
        target._invariants = tuple(target.invariants()) + tuple(
            config.extra_invariants)


def _coverage_gap_reason(model_coverage: dict) -> str:
    """Name the count, the first gap and the constructs to model next."""
    gaps = model_coverage.get("gaps") or []
    first = gaps[0] if gaps else {}
    where = f"{first.get('path', '')}:{first.get('line', '')}"
    what = (first.get("statement") or first.get("callee_op")
            or first.get("name") or "unknown")
    reason = (f"model coverage incomplete: {len(gaps)} reachable item(s) are "
              f"outside the model (a named gap, not a clean result); first at "
              f"{where} ({first.get('kind', 'gap')}: {what})")
    constructs = model_coverage.get("gap_summary") or []
    if constructs:
        reason += "; next to model: " + ", ".join(
            f"{row.get('gaps', 0)}x {row.get('construct', '')}"
            for row in constructs[:3])
    return reason + ". A clean search is not a clean target"


def _escalation_stage(result: "PipelineResult", config: "PipelineConfig") -> None:
    """Hand every model gap to the reader that covers it, then continue.

    A gap is not a stop. The pipeline already carries the model-coverage ledger,
    so every function and call edge the model refused is planned against the
    remedy table; a missing engine is installed through the repository's own
    pinned recipe and run behind the compatibility gate. The reader's own state
    is recorded and the verdict is unchanged: an engine that ran is a lead, not
    a proof, and a construct no engine ran stays a gap.
    """
    if not config.auto_escalate:
        return
    if result.escalation:
        return
    gaps = (result.model_coverage or {}).get("gaps") or []
    if not gaps:
        return
    from .escalation import escalate_plan, plan_coverage

    try:
        from .toolchain.detect import detect_stack

        languages = tuple(entry.language.lower()
                          for entry in detect_stack(config.source_path).languages)
    except Exception:  # noqa: BLE001 -- detection is an enhancement, not a gate
        languages = ()
    try:
        ledger = plan_coverage(gaps, languages=languages)
        result.escalation = ledger.to_dict()
        _stage(result, "escalation", ledger.status, ledger.detail,
               result.escalation)
        if ledger.status != "PLANNED":
            return
        # Installing a reader is not executing it: a missing engine is installed
        # through the repository's own pinned recipe even when no record is
        # bound, so the only thing left to do is bind the record.
        ledger = escalate_plan(
            config.source_path, ledger, compatibility=config.compatibility,
            install=bool(config.auto_install), languages=languages,
            target_component=str(getattr(config, "component", "") or ""),
            repository=config.repository or "", commit=config.commit or "")
        if config.compatibility is None:
            ledger.detail += ("; bind a compatibility record (blackheart compat "
                              "check) so the reader may run")
        result.escalation = ledger.to_dict()
        _stage(result, "escalation", ledger.status, ledger.detail,
               result.escalation)
    except Exception as exc:  # noqa: BLE001 -- a lead stage must not sink the run
        result.escalation = {"status": "ERROR",
                             "detail": f"{type(exc).__name__}: {exc}"}
        _stage(result, "escalation", "ERROR", result.escalation["detail"],
               result.escalation)


def run_source_pipeline(config: PipelineConfig) -> PipelineResult:
    """The source loop, with the numeric verdict applied to every return path."""
    result = _apply_math_verdict(_run_source_pipeline(config), config)
    _escalation_stage(result, config)
    return result


def _run_source_pipeline(config: PipelineConfig) -> PipelineResult:
    """Run the whole loop on local source, with no human-authored hypothesis.

    This is the source-only counterpart of :func:`run_pipeline`. It scans the
    supplied tree, builds the executable model, lets the bounded-exhaustive
    certifier find every violating invariant, prices each witness, selects the
    strongest one, re-runs it in a fresh model, optionally runs a source-level
    Foundry PoC, and records the result. A run that names a deployed address
    binds the tree to that runtime and carries the truth into the finding
    (``source_bound``); a run that names none stays source-only and says so.
    """
    from .assurance.certify import certify
    _started = time.monotonic()
    from .toolchain.enforce import CompatibilityError, self_test_authority

    result = PipelineResult(
        address=f"local:{config.contract_name or Path(config.source_path).name}",
        chain_id=0)

    from .toolchain.ensure import auto_install_enabled, ensure_stack

    auto = auto_install_enabled() if config.auto_install is None else config.auto_install
    if auto and not config.install_tools and not config.provision:
        # Install what the detected stack needs before the run needs it. This is
        # the same plan ``ingest --install-tools`` uses, executed automatically so
        # a missing binary never ends a run as "not installed"; a tool no recipe
        # can provide is named in the stage and in the verdict, never hidden.
        ensured = ensure_stack(config.source_path)
        result.provision = {"ensure": ensured}
        if ensured["unavailable"]:
            missing = ", ".join(f"{row['tool']} ({row['reason']})"
                                for row in ensured["unavailable"][:4])
            result.reasons.append(
                f"stack tools unavailable: {missing}; the core engines ran, the "
                f"tools that need them did not")
            _stage(result, "toolchain", "MISSING", result.reasons[-1], ensured)
        else:
            detail = ("all stack tools present" if not ensured["installed"]
                      else "installed: " + ", ".join(ensured["installed"]))
            _stage(result, "toolchain", "READY", detail, ensured)
    if config.provision or config.install_tools:
        # The explicit path: plan (``--provision``) or install through the pinned
        # recipes (``--install-tools``), which is the operator's own consent gate.
        from .toolchain.provision import apply_provision, plan_provision

        plan = plan_provision(config.source_path)
        applied = apply_provision(plan, install=config.install_tools)
        if config.install_tools:
            plan = plan_provision(config.source_path)  # re-plan: did the install land?
        result.provision = {"plan": plan.to_dict(), "applied": applied}
        _stage(result, "provision", plan.status,
               f"provision {plan.status}: {len(plan.missing)} tool(s) missing"
               + ("" if config.install_tools else " (--install-tools to install)"),
               result.provision)
        if plan.status != "READY" and plan.missing:
            names = ", ".join(sorted({s.tool for s in plan.missing if s.tool}))
            result.reasons.append(
                f"stack tools not ready ({names}); the core engines ran, the "
                f"external engines did not")

    from .belief import believe, require_belief
    from .belief.gate import BeliefError

    # The belief must describe the surface this pipeline actually read. The
    # language detector can see a tooling file in another language (a Hardhat
    # ``deploy/*.ts``) and then refuse to believe a Solidity target for a reason
    # that has nothing to do with the target.
    belief_language = ("solidity" if config.belief_language == "auto"
                       else config.belief_language)
    ledger = believe(config.source_path, language=belief_language)
    result.belief = ledger.to_dict()
    _stage(result, "belief", ledger.status,
           "claims falsified" if ledger.tested else
           ("; ".join(ledger.reasons) or "belief untested"),
           ledger.to_dict())
    if config.require_belief:
        try:
            require_belief(config.source_path, ledger)
        except BeliefError as exc:
            result.status = "UNFALSIFIED"
            result.reasons = [str(exc)]
            return result

    if config.unnamed:
        try:
            from .ingest.source_model import derive_model_target
            from .relations import investigate
            from .relations.execute import execute_relations

            control_target = None
            if config.control_source:
                try:
                    control_target = derive_model_target(
                        config.control_source,
                        contract=config.control_contract or "").target
                except Exception:  # noqa: BLE001 -- a missing twin is not fatal
                    control_target = None
            report = investigate(path=config.source_path,
                                 contract=config.contract_name,
                                 control=control_target)
            if config.unnamed_execute:
                report = execute_relations(
                    report, source=config.source_path,
                    control_source=config.control_source,
                    contract=config.contract_name)
            result.relations = report.to_dict()
            _stage(result, "relations",
                   "BOUND" if result.relations.get("bounded") else report.verdict,
                   f"{len(result.relations.get('bounded', []))} bounded, "
                   f"{report.generated} generated", result.relations)
        except Exception as exc:  # noqa: BLE001 -- a lead stage must not sink the run
            result.relations = {"status": "ERROR",
                                "detail": f"{type(exc).__name__}: {exc}"}
            _stage(result, "relations", "ERROR", result.relations["detail"])

    if config.scan_leads:
        # ``ingest`` reports the scanner's leads; the pipeline must not drop them.
        # A bounded search that found nothing is qualified by the leads it did not
        # certify, so a ``NO_VIOLATION`` is never read as a clean target.
        try:
            from .scan.engine import scan_tree as _scan_tree

            scan_report = _scan_tree(config.source_path)
            result.leads = [flag.as_dict() for flag in scan_report.flags]
            _stage(result, "leads",
                   "LEADS" if result.leads else "NO_LEADS",
                   f"{len(result.leads)} scanner lead(s) not certified by the model",
                   {"count": len(result.leads)})
        except Exception:  # noqa: BLE001 -- a scanner failure is not a clean result
            result.leads = []

    if config.math:
        _run_math_stage(result, config)

    if config.model_gaps:
        # The model's own backlog: the statements it could not read, ranked by the
        # bug classes they blind. A gap is a lead about the model, never a finding.
        try:
            from .ingest.model_gap import profile_tree

            profile, profiled = profile_tree(config.source_path)
            result.model_gaps = {**profile.to_dict(), "profiled": list(profiled)}
            _stage(result, "model-gaps", "PROFILED", profile.verdict_line(),
                   result.model_gaps)
            # Every gap carries the reader that can cover it. Planning needs no
            # tool and no record, so an incomplete model is never reported without
            # the remedy for the shape it could not read.
            from .escalation import plan as plan_escalation

            try:
                from .toolchain.detect import detect_stack

                languages = tuple(e.language.lower()
                                  for e in detect_stack(config.source_path).languages)
            except Exception:  # noqa: BLE001 -- detection is not a gate
                languages = ()
            ledger = plan_escalation(profile, languages=languages)
            result.escalation = ledger.to_dict()
            _stage(result, "escalation", ledger.status, ledger.detail,
                   result.escalation)
        except Exception as exc:  # noqa: BLE001 -- a profiling failure is a gap
            result.model_gaps = {"error": str(exc)}

    from .ingest import assess_coverage

    files = _read_source_files(config.source_path)
    if config.solc_input:
        from .ingest.solc_input import SolcInputError, load_solc_input
        try:
            build = load_solc_input(config.solc_input)
        except SolcInputError as exc:
            result.status = "ERROR"
            result.reasons = [f"could not read the solc build input: {exc}"]
            _stage(result, "model", "ERROR", result.reasons[0])
            return result
        files = dict(build.sources)
        # The build input's own source list *is* the surface; the tree's other
        # languages are outside this build, and saying so is not a coverage claim.
        result.coverage = {
            "status": "SOLC_INPUT",
            "root": build.path,
            "sources": len(files),
            "detail": ("the run's surface is the build input's own source list; "
                       "the tree's other files were not read"),
            "settings": build.compile_settings(),
        }
        _stage(result, "coverage", "SOLC_INPUT", result.coverage["detail"],
               result.coverage)
        coverage = None
    else:
        coverage = assess_coverage(
            config.source_path, "solidity",
            allow_unscanned=tuple(config.allow_unscanned))
        result.coverage = coverage.to_dict()
    if coverage is not None and coverage.blocked and not files:
        # The tree carries no Solidity at all, so "Scanned: solidity" would
        # describe a scan that never happened. Name the language the registry
        # models and the command that runs it instead.
        reason = _unsupported_source_reason(config.source_path)
        result.status = "BLOCKED"
        result.reasons = [reason]
        _stage(result, "language", "BLOCKED", reason, coverage.to_dict())
        return result
    if coverage is not None and coverage.blocked:
        result.status = "BLOCKED"
        result.reasons = [coverage.block_message()]
        _stage(result, "coverage", "BLOCKED", coverage.block_message(), coverage.to_dict())
        return result
    if not files:
        result.status = "UNMODELLED"
        result.reasons = [f"no Solidity source found at {config.source_path!r}"]
        _stage(result, "model", "UNMODELLED", result.reasons[0])
        return result
    if config.address and (config.rpc or config.runtime_code is not None):
        # Binding the operator's tree to the address they named is part of the
        # claim, so every source path (sweep, protocol, single contract) carries
        # the same truth record. A failed bind stays unproven, never disproven.
        truth = _source_deployment_truth(config, files)
        result.deployment = truth
        bound = bool(truth.get("source_bound"))
        _stage(result, "deploy", "VERIFIED" if bound else "UNAVAILABLE",
               (f"local source bound to the runtime at {config.address.lower()}"
                if bound else
                "the local source was not bound to the runtime: "
                + str((truth.get("runtime_binding") or {}).get("reason")
                      or ", ".join(truth.get("limitations") or [])
                      or truth.get("status"))),
               truth)
    if not config.control_source and config.auto_control and config.contract_name:
        # Discover the control as soon as the tree is readable, so the record
        # names it (or why not) even when the search finds nothing to verify.
        _discover_control(config, files, config.contract_name, result)

    _run_fork_repro(config, result)

    surface_source = "scanner"
    ast_reason = ""
    contracts = ()
    ast_units: list[tuple[str, dict]] = []
    #: The whole tree as the lexer sees it. A compiler run is narrowed to one
    #: entry file's import closure, so its contract list is *smaller* than the
    #: tree; deciding which contracts to screen from it let one compiled target
    #: stand in for the tree and reported a clean result over an unexamined
    #: sibling.
    scanned_contracts = _source_contracts(files)
    if config.solc_input:
        from .ingest.compile import compile_solc_input
        from .ingest.solc_input import load_solc_input

        build = load_solc_input(config.solc_input)
        compiler = config.compiler or build.compiler_version
        if not compiler:
            ast_reason = ("the build input names no compiler; pass --compiler "
                          "with the version the deployment was built with")
        else:
            binary = _solc_binary(compiler)
            compiled = compile_solc_input(build, binary) if binary else None
            if compiled is None:
                ast_reason = (f"the compiler {compiler!r} could not be resolved; "
                              "the lexer scanner was used")
            elif compiled.ok:
                contracts = _with_declaration_surfaces(
                    _ast_contracts_from_artifacts(compiled.artifacts, files), files)
                if contracts:
                    surface_source = "ast"
                    ast_units = sorted(
                        {str(a.path).split(":", 1)[0]: a.ast
                         for a in compiled.artifacts.values()
                         if getattr(a, "ast", None)}.items())
                else:
                    ast_reason = "the build input produced no source-unit AST"
            else:
                ast_reason = (f"compiler AST unavailable ({compiled.status}): "
                              f"{compiled.reason}; using the lexer scanner")
    elif config.ast_path:
        try:
            ast_units = _load_ast_units(config.ast_path)
            contracts = _with_declaration_surfaces(
                _ast_contracts_units(ast_units, files), files)
        except (OSError, ValueError, TypeError) as exc:
            result.status = "ERROR"
            result.reasons = [f"could not read AST {config.ast_path!r}: {exc}"]
            _stage(result, "model", "ERROR", result.reasons[0])
            return result
        if not contracts:
            result.status = "UNMODELLED"
            result.reasons = [f"AST {config.ast_path!r} has no contract definitions"]
            _stage(result, "model", "UNMODELLED", result.reasons[0])
            return result
        surface_source = "ast"
    elif config.compiler_ast:
        from .ingest.solc import compile_sources, discover_compile_settings

        target_surface = _pick_contract(scanned_contracts, config.contract_name)
        entry = (target_surface.path,) if target_surface is not None else ()
        project_root = _project_root(config.source_path, config.project_root)
        # Compile with the settings the project itself declares: a contract built
        # with ``via_ir`` or a specific optimizer does not compile without them
        # ("Stack too deep"), and a build failure is not a clean build.
        settings = discover_compile_settings(project_root) if project_root else {}
        compiled = compile_sources(
            files, compiler=config.compiler, entry_files=entry,
            include_paths=_include_paths_with_vendored(config),
            remappings=config.remappings,
            project_root=project_root,
            optimizer=settings.get("optimizer"),
            optimizer_runs=settings.get("optimizer_runs"),
            via_ir=settings.get("via_ir"),
            evm_version=str(settings.get("evm_version") or ""))
        if compiled.ok:
            contracts = _with_declaration_surfaces(
                _ast_contracts_from_artifacts(compiled.artifacts, files), files)
            if contracts:
                surface_source = "ast"
                ast_units = sorted(
                    {str(a.path).split(":", 1)[0]: a.ast
                     for a in compiled.artifacts.values()
                     if getattr(a, "ast", None)}.items())
            else:
                ast_reason = "the compiler produced no source-unit AST"
        else:
            ast_reason = (f"compiler AST unavailable ({compiled.status}): "
                          f"{compiled.reason}; using the lexer scanner")
    if not contracts:
        contracts = scanned_contracts
    if config.protocol:
        return _run_protocol_source_pipeline(
            config, result, files, contracts, surface_source, ast_reason)
    if not config.contract_name:
        # The sweep decides over the whole scanned tree, never over the possibly
        # narrowed compile result: a compiler run covers one entry's closure, and
        # a one-contract list made the tree look screened when it was not.
        production = _production_contracts(scanned_contracts)
        if len({c.name for c in production}) > 1:
            return _run_source_sweep(
                config, result, files, scanned_contracts, surface_source,
                ast_reason)
    contract = _pick_contract(contracts, config.contract_name)
    if contract is None:
        result.status = "UNMODELLED"
        result.reasons = [
            (f"contract {config.contract_name!r} was not found in the source"
             if config.contract_name else "no contract surface recovered from the source")]
        _stage(result, "model", "UNMODELLED", result.reasons[0])
        return result
    registry = _contract_registry(contracts)
    # A base the target inherits may live in a vendored dependency under lib/
    # (OpenZeppelin ``Ownable2Step``, ``ERC20``): merge the target's own import
    # closure first, so an inherited modifier (``onlyOwner``) and its state resolve,
    # and so the token-assumption below sees a real ERC20/IERC20 and does not compose
    # a duplicate -- a phantom ``totalSupply`` beside the real ``_totalSupply``
    # fabricated a conservation break on every mint. In-tree surfaces win.
    for _dep_name, _dep_surface in _import_closure_registry(
            config.source_path, contract, config.project_root).items():
        registry.setdefault(_dep_name, _dep_surface)

    # SafeERC20 moves a token named only in code (``IERC20(underlying)``); when
    # the interface lives in a vendored dependency the hygiene loader skips, the
    # receiver resolved to nothing. Compose the canonical token for a standard
    # ERC20 name the tree references but does not carry, so the transfer is a
    # resolvable edge and the model actually moves it -- the same narrow
    # assumption ``ingest/token_interface`` already makes.
    from .ingest.token_interface import assume_referenced_erc20
    registry, _token_notes, _token_assumed = assume_referenced_erc20(registry)
    if _token_notes:
        _stage(result, "token-assumption", "ASSUMED", "; ".join(_token_notes))

    # A vendored tree declares one name many times; the import graph says which
    # copy the target inherits, so it overrides the scan-order choice.
    registry.update(resolve_imports(contract, contracts))
    identity = _source_identity(files, contract, config.source_path)
    result.target = identity.name
    result.identity = identity.to_dict()

    chosen_surface = {"source": surface_source}

    def _synthesise():
        from .ingest.model_coverage import coverage_for_contract

        if surface_source == "ast" and ast_units:
            from .ingest.ast_synth import synthesize_ast_units

            ast_target, ast_report = synthesize_ast_units(
                ast_units, files, contract_name=contract.name, registry=registry)
            ast_cov = coverage_for_contract(contract, ast_report, ast_target,
                                            tree=registry)
            if ast_cov.complete:
                return ast_target, ast_report
            # The compiler AST is the precise surface, but it can recover fewer
            # statements than the lexer (an AST body the statement reader cannot
            # slice). Keep whichever model covers more of the contract, and name
            # the switch, so a surface limitation never reads as a clean model.
            lex_target, lex_report = synthesize(contract, registry=registry)
            lex_cov = coverage_for_contract(contract, lex_report, lex_target,
                                            tree=registry)
            if _surface_preference(ast_report, ast_cov, lex_report,
                                   lex_cov) == "lexer":
                chosen_surface["source"] = "lexer"
                chosen_surface["note"] = (
                    f"the single-contract pre-check preferred the lexer statement "
                    f"reader (the compiler AST models "
                    f"{len(ast_report.modelled_ops)} operation(s) with "
                    f"{len(ast_cov.gaps)} reachable gap(s); the lexer models "
                    f"{len(lex_report.modelled_ops)} with {len(lex_cov.gaps)}); the "
                    f"composition reads the compiled surfaces")
                return lex_target, lex_report
            return ast_target, ast_report
        return synthesize(contract, registry=registry)

    try:
        if config.compatibility is not None:
            with _guard(config.compatibility, identity):
                target, report = _synthesise()
        else:
            # A local source model is a repository fixture execution. It is
            # gated by the same record as every other fixture, not exempted.
            with self_test_authority("source-pipeline"):
                target, report = _synthesise()
    except CompatibilityError as exc:
        result.status = "BLOCKED"
        result.reasons = [str(exc)]
        _stage(result, "model", "BLOCKED", str(exc))
        return result
    except Exception as exc:  # noqa: BLE001
        result.status = "ERROR"
        result.reasons = [f"{type(exc).__name__}: {exc}"]
        _stage(result, "model", "ERROR", result.reasons[0])
        return result

    _apply_model_config(target, config)
    token_reason = _declared_token_reason(contract, contracts)
    link_reason = _in_tree_call_reason(contract, report, contracts)
    compose_reason = token_reason or link_reason
    if _calls_back_to_actor(target) or compose_reason:
        # The single-contract engine has no re-entry and cannot move a callee's
        # state, so a search over this model would be clean over a model that
        # cannot express the attack (a DAO withdrawal, or any token movement).
        # Compose the contract: same engine, and the callback becomes a bounded
        # re-entry and the token becomes a modelled contract.
        reasons = []
        if _calls_back_to_actor(target):
            reasons.append("composed with itself to model the actor callback "
                           "as a re-entry")
        if token_reason:
            reasons.append(token_reason)
        if link_reason:
            reasons.append(link_reason)
        surface_note = chosen_surface.get("note", "")
        # The pre-check may have preferred the lexer over a compiled AST that
        # models less of this contract; the composition must read the surface
        # the model actually chose, or it loses every construct the lexer
        # recovered (a loop became an AST gap again).
        composition_contracts, composition_source = _composition_surfaces(
            contracts,
            _composition_surface_source(ast_units, chosen_surface), files)
        return _run_protocol_source_pipeline(
            config, result, files, composition_contracts, composition_source,
            "; ".join(x for x in (ast_reason, surface_note, *reasons) if x),
            roots=(contract.name,))

    from .ingest.model_coverage import coverage_for_contract

    model_coverage = coverage_for_contract(
        contract, report, target, tree=registry).to_dict()

    linked = [g for g in (model_coverage.get("gaps") or [])
              if str(g.get("status", "")).upper() == "LINKED"]
    if linked and not model_coverage.get("complete", True):
        # A call through a state variable whose declared type is a contract in
        # the same tree can be modelled — by the composition, not by a single
        # contract's frame. Composing is the honest answer; leaving it as a gap
        # would report a model that cannot express the token movement.
        names = ", ".join(sorted({str(g.get("callee_op") or g.get("callee") or "")
                                  for g in linked}))
        # The composition is built from the lexical surface, the one whose
        # declared receiver types resolve to tree contracts; the compiler AST
        # keeps its advantage (exact statements) in the single-contract frame.
        # Coverage is measured on whichever model runs, so the choice cannot
        # turn a gap into a clean result.
        composition_contracts, composition_source = _composition_surfaces(
            contracts, "ast" if ast_units else chosen_surface["source"], files)
        return _run_protocol_source_pipeline(
            config, result, files, composition_contracts, composition_source,
            (f"the single-contract model leaves linked call(s) "
             f"({names or 'in-tree receiver'}) outside its frame; composed the "
             f"{composition_source} surface to model them"),
            roots=(contract.name,))

    result.model_coverage = model_coverage
    model_status = ("UNMODELLED" if not report.modelled_ops else
                    "INCOMPLETE" if not model_coverage.get("complete", True) else
                    "CERTIFIED")
    result.model = {
        "status": model_status,
        "contract": contract.name,
        "source_bound": False,
        "binding": {"source": "local", "path": config.source_path,
                    "surface_source": chosen_surface["source"],
                    "repository": identity.repository, "commit": identity.commit},
        "report": report.__dict__,
        "model_coverage": model_coverage,
        "reasons": [x for x in (ast_reason, chosen_surface.get("note", "")) if x],
    }
    _stage(result, "coverage",
           "COMPLETE" if model_coverage.get("complete") else "INCOMPLETE",
           (f"{model_coverage.get('summary', {}).get('modelled_functions', 0)}/"
            f"{model_coverage.get('summary', {}).get('reachable_functions', 0)} "
            f"reachable functions modelled; "
            f"{model_coverage.get('summary', {}).get('gaps', 0)} gap(s)"),
           model_coverage)
    _stage(result, "model", result.model["status"],
           f"{contract.name}: {len(report.modelled_ops)} modelled, "
           f"{len(report.unmodelled_ops)} unmodelled via {chosen_surface['source']}"
           + (f" ({ast_reason})" if ast_reason else ""), result.model)
    if not report.modelled_ops:
        result.status = "UNMODELLED"
        result.reasons = ["no externally callable function could be modelled"]
        return result

    if config.dataflow:
        try:
            from .dataflow import analyse_source

            flow = analyse_source(files, contract_name=contract.name)
            result.dataflow = flow.to_dict()
            _stage(result, "dataflow", "LEADS",
                   f"{len(flow.unprivileged)} unprivileged taint flow(s) "
                   f"across {flow.functions} function(s)", result.dataflow)
        except Exception as exc:  # noqa: BLE001 -- a lead stage must not sink the run
            result.dataflow = {"status": "ERROR",
                               "detail": f"{type(exc).__name__}: {exc}"}
            _stage(result, "dataflow", "ERROR", result.dataflow["detail"])

    if config.flash:
        try:
            from .value.flash import flash_bundles as _flash

            flash_report = _flash(target, depth=4)
            result.flash = flash_report.to_dict()
            _stage(result, "flash", flash_report.status,
                   (f"own capital {flash_report.own_capital}, borrowed "
                    f"{flash_report.best.borrowed if flash_report.best else 0}, "
                    f"net {flash_report.best.net if flash_report.best else 0} of a "
                    f"{flash_report.backing} backing"),
                   result.flash)
        except Exception as exc:  # noqa: BLE001 -- a lead stage must not sink the run
            result.flash = {"status": "ERROR",
                            "detail": f"{type(exc).__name__}: {exc}"}
            _stage(result, "flash", "ERROR", result.flash["detail"])

    if config.manipulation:
        try:
            from .manipulation import build_plan, compose_chains, match_contract

            from .manipulation.model import (
                contracts_from_source, model_contracts, run_model_targets,
            )

            man_report = match_contract(contract, surfaces=(contract,))
            chains = compose_chains(man_report)
            result.manipulation = build_plan(man_report, chains).to_dict()
            control = None
            if config.control_source:
                control = model_contracts(
                    contracts_from_source(config.control_source),
                    contract=config.control_contract or contract.name)
            result.manipulation["model"] = run_model_targets(
                model_contracts((contract,)), control).to_dict()
            _stage(result, "manipulation",
                   "LEADS" if result.manipulation["leads"] else "NO_LEADS",
                   f"{len(result.manipulation['leads'])} lead(s), "
                   f"{len(result.manipulation['chains'])} chain(s)",
                   result.manipulation)
        except Exception as exc:  # noqa: BLE001 -- a lead stage must not sink the run
            result.manipulation = {"status": "ERROR",
                                   "detail": f"{type(exc).__name__}: {exc}"}
            _stage(result, "manipulation", "ERROR", result.manipulation["detail"])

    try:
        cert_cfg, conditioning = _conditioned_certify_config(config, target)
        if conditioning:
            result.conditioning = conditioning
        cert = certify(target, cert_cfg)
    except CompatibilityError as exc:
        result.status = "BLOCKED"
        result.reasons = [str(exc)]
        _stage(result, "certify", "BLOCKED", str(exc))
        return result
    except Exception as exc:  # noqa: BLE001
        result.status = "ERROR"
        result.reasons = [f"{type(exc).__name__}: {exc}"]
        _stage(result, "certify", "ERROR", result.reasons[0])
        return result

    if not cert.broke:
        solved = _bmc_escalation(result, target, config, cert)
        if solved is not None:
            cert = solved
    if not cert.broke:
        fallback = _portfolio_fallback(target, config, identity, cert,
                                       started=_started, result=result)
        if fallback is not None:
            cert = fallback
    if not cert.broke:
        # The same escalation the deployment path has. Without it ``config.plan``
        # was honoured only by ``run_pipeline``, so ``blackheart solve --source``
        # reported "no plan was attempted" and a bounded negative looked like the
        # end of the investigation.
        planned = _plan_escalation(result, target, config)
        if planned is not None:
            cert = planned
    if cert.broke and config.patch:
        try:
            from .patch import control_for

            identity_dict = result.identity or {}
            # The same local-tree authority the model was built under: a source
            # run has no third-party record to bind, and the gate still decides.
            with self_test_authority("source-pipeline-patch"):
                outcome = control_for(
                    cert, target,
                    repository=str(identity_dict.get("repository", "")),
                    commit=str(identity_dict.get("commit", "")))
            result.patch = outcome.to_dict()
            _stage(result, "patch", outcome.status, outcome.reason, result.patch)
        except Exception as exc:  # noqa: BLE001 - a lead stage must not sink the run
            result.patch = {"status": "ERROR",
                            "detail": f"{type(exc).__name__}: {exc}"}
            _stage(result, "patch", "ERROR", result.patch["detail"])
    if config.derive_control and not config.control_source:
        _derive_control(result, target, tuple(contracts), config)
    if not cert.broke:
        if _belief_blocks_clean(result):
            detail = ("; ".join(result.belief.get("reasons", []))
                      or "no claim was actually tested")
            coverage = result.model_coverage or {}
            if coverage and not coverage.get("complete", True):
                summary = coverage.get("summary") or {}
                detail += (f"; model coverage {summary.get('modelled_functions', 0)}/"
                           f"{summary.get('reachable_functions', 0)} reachable functions, "
                           f"{summary.get('gaps', 0)} gap(s)")
            result.status = "INCOMPLETE"
            result.reasons = [f"belief is UNTESTED: {detail}; a clean search "
                              "is not a clean target"]
            _stage(result, "certify", "INCOMPLETE", result.reasons[0])
            return result
        report = result._completeness_report()
        if not report.admissible("NO_VIOLATION"):
            gaps = model_coverage.get("gaps") or []
            if gaps:
                reason = _coverage_gap_reason(model_coverage)
            else:
                reason = ("completeness gate open: "
                          + (report.reason or "a core dimension is not closed"))
            result.status = "INCOMPLETE"
            result.reasons = [reason]
            _stage(result, "certify", "INCOMPLETE", reason, report.to_dict())
            return result
        truncated = _certificate_truncation(cert, config)
        if truncated:
            result.status = "INCOMPLETE"
            result.reasons = [truncated]
            _stage(result, "certify", "INCOMPLETE", truncated)
            return result
        empty = _no_invariant(target)
        if empty:
            result.status = "INCOMPLETE"
            result.reasons = [empty]
            _stage(result, "certify", "INCOMPLETE", empty)
            return result
        inert = _model_never_moved(target)
        if inert:
            result.status = "INCOMPLETE"
            result.reasons = [inert]
            _stage(result, "certify", "INCOMPLETE", inert)
            return result
        result.status = "NO_VIOLATION"
        result.reasons = [f"no violation within depth {config.max_depth} over the "
                          "modelled source surface; this is a bound, not proof of safety"]
        _stage(result, "certify", "NO_VIOLATION", result.reasons[0])
        return result

    violation, steps, economic = _best_violation(cert, target, prefer_renderable=config.run_poc)
    invariant_id = str(violation.get("invariant_id", ""))
    if not invariant_id or not steps:
        result.status = "ERROR"
        result.reasons = ["the certifier returned a proof without a usable witness"]
        _stage(result, "certify", "ERROR", result.reasons[0])
        return result
    result.invariant_id = invariant_id
    result.certificate = violation
    result.economic = economic
    from .witness import source_trace as _source_trace

    result.source_trace = [frame.to_dict() for frame in
                           _source_trace(contract, steps,
                                         source_path=contract.path or config.source_path)]
    _stage(result, "certify", "CERTIFIED",
           f"{invariant_id}: {len(steps)} step(s); selected from "
           f"{len(cert.violations)} violation(s)", violation)
    _stage(result, "price",
           "PRICED" if economic.get("financial_impact_established") else "NO_IMPACT",
           _impact_line(economic)
           if economic.get("financial_impact_established") else
           "state changed but no tracked value movement", economic)

    # A guarded control: supplied, or discovered in the target's own tree. In a
    # composed protocol the witness names the vulnerable contract; the root
    # contract may have no name of its own.
    control_factory = None
    control_reason = ""
    witness_contract = next(
        (str(s.target_contract).split(":")[-1] for s in steps
         if getattr(s, "target_contract", "")), "")
    composed = sorted(getattr(target, "targets", {}) or {})
    control_source, control_contract_name = _discover_control(
        config, files,
        witness_contract or contract.name
        or (composed[0] if len(composed) == 1 else ""), result)
    if control_source:
        control_files = _read_source_files(control_source)
        control_contracts = _source_contracts(control_files)
        control_contract = _pick_contract(control_contracts, control_contract_name)
        if control_contract is None:
            control_reason = "the control source has no matching contract"
        else:
            try:
                from .ingest.protocol import ProtocolTarget, build_protocol

                if isinstance(target, ProtocolTarget):
                    # The target is a composition, so its control must be one
                    # too: a single-contract synthesis declares no cross-contract
                    # invariant and could never match the composed id.
                    control_target, _ = build_protocol(
                        _contract_registry(control_contracts),
                        infer_links=config.protocol_infer_links,
                        name="protocol-control",
                        roots=(control_contract.name,))
                else:
                    control_target, _ = synthesize(
                        control_contract,
                        registry=_contract_registry(control_contracts))
                _apply_model_config(control_target, config)
            except Exception as exc:  # noqa: BLE001
                control_reason = f"control synthesis failed: {type(exc).__name__}: {exc}"
            else:
                if _control_declares(
                        {i.inv_id for i in control_target.invariants()},
                        invariant_id, control_contract_name):
                    control_factory = control_target.fresh_instance
                else:
                    control_reason = (f"control does not declare {invariant_id}; "
                                      "it cannot discriminate this violation")
    if control_reason:
        result.reasons.append(control_reason)

    # Source-level Foundry PoC.
    if config.run_poc:
        candidate = None
        control_name = (str((result.auto_control or {}).get("contract") or "")
                        or str(control_contract_name or ""))
        if (control_name and control_name != contract.name
                and not config.constructor_args and not config.proxy):
            # The discovered guarded twin is rendered as a control, so the PoC
            # proves the witness is specific: it passes on the target and fails
            # on the patched twin. Fall back to the target-only renderer when
            # the twin cannot be expressed as a second deployment.
            from .pocgen import render_protocol_poc

            # A twin supplied as a separate file is not in the target's own
            # ``files`` map, so the control test could never be rendered and the
            # record carried no control evidence. Bring it in: the PoC is the
            # place where "the twin rejects it" is proven by execution.
            poc_files, poc_surfaces = _poc_sources_with_control(
                files, {c.name: c for c in contracts}, control_source,
                control_name)
            surfaces = {name: surface for name, surface in poc_surfaces.items()
                        if name in {contract.name, control_name}}
            if len(surfaces) == 2:
                # A step carries the model's contract id (``ingest:Bank``); the
                # renderer deploys by contract name. Strip the provenance prefix
                # so the step resolves to the deployment it names.
                from dataclasses import replace as _replace_step

                render_steps = [
                    _replace_step(
                        step,
                        target_contract=(step.target_contract.split(":")[-1]
                                         if step.target_contract
                                         else step.target_contract))
                    for step in steps]
                candidate = render_protocol_poc(
                    poc_files, surfaces, render_steps, invariant_id,
                    control_name=control_name, default_target=contract.name)
                if not candidate.rendered:
                    result.reasons.append(
                        f"the guarded twin {control_name!r} could not be rendered "
                        f"into the PoC ({candidate.status}: {candidate.reason}); "
                        "the target-only PoC was rendered instead")
                    candidate = None
        if candidate is None:
            candidate = render_source_poc(
                files, contract.name, report.path, steps, invariant_id,
                constructor_args=config.constructor_args, proxy=config.proxy,
            )
        if not candidate.rendered:
            result.poc = candidate.to_dict()
            _stage(result, "poc", candidate.status, candidate.reason,
                   candidate.to_dict())
        else:
            try:
                with self_test_authority("source-pipeline-poc"):
                    poc_compat, poc_repo, poc_commit = _poc_gate(config, identity)
                    outcome = execute_source_poc(
                        candidate, compatibility=poc_compat,
                        target_component=identity.name,
                        repository=poc_repo, commit=poc_commit,
                        timeout=config.poc_timeout,
                        runner=getattr(config, "poc_runner", None),
                    )
                _record_poc_source(result, candidate, outcome)
                _stage(result, "poc", outcome.status, outcome.detail,
                       result.poc)
                if outcome.control is not None:
                    # ``execute_source_poc`` already ran the guarded twin and
                    # folded its verdict into ``outcome.status``; keep the run
                    # itself as evidence instead of discarding it.
                    result.poc_control = outcome.control.as_dict()
                    _stage(result, "poc-control", outcome.control.status,
                           _control_stage_detail(outcome.control.status,
                                                 outcome.control.detail),
                           result.poc_control)
            except CompatibilityError as exc:
                result.poc = {"status": "BLOCKED", "detail": str(exc)}
                _stage(result, "poc", "BLOCKED", str(exc))
            except Exception as exc:  # noqa: BLE001
                result.poc = {"status": "ERROR",
                              "detail": f"{type(exc).__name__}: {exc}"}
                _stage(result, "poc", "ERROR", result.poc["detail"])
    else:
        _stage(result, "poc", "SKIPPED", "run_poc is disabled")

    verifier = IndependentSequenceVerifier(
        target.fresh_instance,
        VerifyConfig(
            control_factory=control_factory,
            in_scope=config.in_scope,
            scope_reference=config.scope_reference,
            authorization_gate_passed=config.authorization_gate_passed,
            producer_engine=config.producer_engine,
            verifier_engine=_verifier_engine(config, result),
            # ``INDEPENDENTLY_VERIFIED`` means a *distinct* engine re-ran the
            # witness. A fresh instance of the declarative model is a re-run, not
            # an independent engine, so a model-only source pipeline (``--no-poc``,
            # or a PoC that never ran) stays REPRODUCED even when the sequence
            # reproduces and the control discriminates. Requiring it here, rather
            # than only under ``--require-independent-engine``, stops a scope
            # declaration alone from promoting an unrecorded engine to a
            # verified result.
            require_distinct_engine=True,
            require_distinct_semantics=True,
        ),
    )
    violation_obj = Violation(
        invariant_id=invariant_id, sequence=steps, minimal_sequence=steps,
        seed=0, actor_roles=sorted({s.actor for s in steps}),
        observed=(violation.get("trace") or [{}])[-1].get("state", {}),
        reachable_by_attacker=bool(violation.get("reachable_by_attacker", False)),
    )
    try:
        if config.compatibility is not None:
            with _guard(config.compatibility, identity):
                verified = verifier.verify(violation_obj, preconditions_satisfiable=True)
        else:
            with self_test_authority("source-pipeline-verify"):
                verified = verifier.verify(violation_obj, preconditions_satisfiable=True)
        result.verification = verified.to_dict()
        _stage(result, "verify", verified.disposition,
               "; ".join(verified.reasons) or verified.disposition,
               verified.to_dict())
    except Exception as exc:  # noqa: BLE001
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
        result.reasons.extend(result.verification.get("reasons", []))
    else:
        result.status = "CERTIFIED_LEAD"
        result.reasons.extend(result.verification.get("reasons", []))
        _stage(result, "finding", "SKIPPED",
               f"verifier disposition {disposition}: no finding written")
        return result

    store = EvidenceStore(config.evidence_root)
    evidence = store.put_json(
        {
            "pipeline": result.to_dict(),
            "source": {"path": config.source_path, "files": sorted(files),
                       "identity": identity.to_dict()},
            "certificate": violation,
            "poc": result.poc,
            "economic": result.economic,
            "verification": result.verification,
            "model_coverage": model_coverage,
        },
        kind="source-reproduction",
        description=f"{invariant_id} in {contract.name} from {config.source_path}",
        command=(f"blackheart pipeline --source {config.source_path} "
                 f"--contract {contract.name}"),
        metadata={"source": config.source_path, "contract": contract.name,
                  "invariant_id": invariant_id},
    )
    evidence_ids = [evidence.evidence_id]
    _stage(result, "evidence", "STORED", evidence.evidence_id,
           {"evidence_id": evidence.evidence_id, "sha256": evidence.sha256})

    if not config.write_finding:
        _stage(result, "finding", "SKIPPED", "write_finding is disabled")
        return result

    attestation, binding, _bound = _source_model_binding(result)
    model = VerifiedModel(
        status="CERTIFIED", attestation=attestation,
        binding={"source": "local", "path": config.source_path,
                 "repository": identity.repository, "commit": identity.commit,
                 **binding},
        contract=contract.name, report=report, certificate=violation,
        target=target, source_bound=_source_model_binding(result)[2],
        model_coverage=model_coverage,
    )
    record = _make_record(config, model, steps, invariant_id, violation,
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
    _write_report_if_live(result, record, repo, config)
    return result
