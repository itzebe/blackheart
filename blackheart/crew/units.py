"""The units themselves: each one runs an existing engine behind a fixed contract.

A unit never invents a verdict. It calls the engine named in its spec, returns
that engine's result verbatim (in ``detail``/``payload``), and lets the
supervisor aggregate. The producer and the verifier are always different units,
so no unit can confirm its own finding.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from ..parallel import map_parallel
from .model import CrewConfig, Hypothesis, UnitOutcome, UnitRole, UnitSpec

#: What a search unit never claims, stated on every hypothesis it raises. A
#: sequence that breaks an invariant is a model-level result: it says nothing
#: about deployment truth and nothing about an independent engine.
_SEARCH_NOT_PROVED = ("deployment truth (the source is not bound to a deployment)",
                      "independent semantics (the producer cannot verify itself)")


@dataclass
class UnitContext:
    """The read-only snapshot a unit sees: the mission and finished units."""

    config: CrewConfig
    outcomes: dict[str, UnitOutcome] = field(default_factory=dict)


def run_unit(spec: UnitSpec, ctx: UnitContext) -> UnitOutcome:
    """Dispatch one unit by role. An unknown role is a plan error, not a skip."""
    handler = {
        UnitRole.RECON: _recon,
        UnitRole.INTAKE: _intake,
        UnitRole.SCAN: _scan,
        UnitRole.MODEL: _model,
        UnitRole.SEARCH: _search,
        UnitRole.CHALLENGE: _challenge,
        UnitRole.VERIFY: _verify,
        UnitRole.REPORT: _report,
    }.get(spec.role)
    if handler is None:
        raise ValueError(f"unit {spec.name!r} has an unknown role {spec.role!r}")
    return handler(spec, ctx)


# --------------------------------------------------------------------------- #
# Recon / intake / scan / model
# --------------------------------------------------------------------------- #

def _recon(spec: UnitSpec, ctx: UnitContext) -> UnitOutcome:
    from ..adversary.search import resolve_actor
    from ..invariants.registry import make_target

    target = make_target(ctx.config.target)
    canonical = str(getattr(target, "name", ctx.config.target))
    actor = resolve_actor(target, ctx.config.actor)
    ops = target.ops()
    invariants = target.invariants()
    actors = sorted({a for op in ops for a in (op.actors or ["attacker"])})
    return UnitOutcome(
        unit=spec.name, role=spec.role.value, engine=spec.engine,
        summary=(f"{len(ops)} op(s), {len(invariants)} invariant(s), "
                 f"actor={actor or 'ambiguous'}"),
        detail={
            "target": canonical,
            "lookup": ctx.config.target,
            "ops": [op.name for op in ops],
            "invariants": [inv.inv_id for inv in invariants],
            "actors": actors,
            "actor": actor,
        },
        depends_on=spec.depends_on,
    )


def _intake(spec: UnitSpec, ctx: UnitContext) -> UnitOutcome:
    from ..intake import intake

    report = intake(ctx.config.source)
    status = "BLOCKED" if report.status == "BLOCKED" else "RAN"
    return UnitOutcome(
        unit=spec.name, role=spec.role.value, engine=spec.engine,
        status=status, summary=f"intake: {report.status}",
        detail=report.to_dict(), verdict=report.status,
        depends_on=spec.depends_on,
    )


def _scan(spec: UnitSpec, ctx: UnitContext) -> UnitOutcome:
    from ..scan import scan_tree

    report = scan_tree(ctx.config.source)
    coverage = []
    for item in report.coverage:
        coverage.append({
            "language": getattr(item, "language", ""),
            "status": getattr(item, "status", ""),
            "files": getattr(item, "files", 0),
        })
    return UnitOutcome(
        unit=spec.name, role=spec.role.value, engine=spec.engine,
        status="BLOCKED" if report.blocked else "RAN",
        summary=f"{len(report.flags)} lead(s), {report.verdict}",
        detail={"flags": len(report.flags), "verdict": report.verdict,
                "coverage": coverage},
        verdict=report.verdict,
        depends_on=spec.depends_on,
    )


def _model(spec: UnitSpec, ctx: UnitContext) -> UnitOutcome:
    from ..ingest import ingest, synthesize

    report = ingest(ctx.config.source)
    targets: list[tuple[str, Any]] = []
    contracts: list[dict] = []
    for contract in report.contracts:
        try:
            target, synthesis = synthesize(contract)
        except Exception as exc:  # noqa: BLE001 -- one contract must not kill the tree
            contracts.append({"contract": contract.name, "status": "ERROR",
                              "error": str(exc)})
            continue
        modelled = len(target.ops())
        contracts.append({
            "contract": contract.name,
            "status": "MODELLED" if modelled else "UNMODELLED",
            "ops": modelled,
            "invariants": [inv.inv_id for inv in target.invariants()],
            "unmodelled": list(getattr(synthesis, "unmodelled", ()))[:10],
        })
        if modelled:
            targets.append((contract.name, target))
    verdict = "MODELLED" if targets else "UNMODELLED"
    return UnitOutcome(
        unit=spec.name, role=spec.role.value, engine=spec.engine,
        summary=f"{len(targets)} modelled contract(s) of {len(report.contracts)}",
        detail={"contracts": contracts, "errors": list(report.errors)},
        verdict=verdict, payload=targets,
        depends_on=spec.depends_on,
    )


# --------------------------------------------------------------------------- #
# Search
# --------------------------------------------------------------------------- #

def _search(spec: UnitSpec, ctx: UnitContext) -> UnitOutcome:
    if ctx.config.kind == "registry":
        return _search_registry(spec, ctx)
    return _search_source(spec, ctx)


def _control_factory(config: CrewConfig) -> Optional[Any]:
    if not config.control:
        return None
    from ..invariants.registry import make_target

    name = config.control
    return lambda: make_target(name)


def _search_registry(spec: UnitSpec, ctx: UnitContext) -> UnitOutcome:
    from ..hunt.orchestrator import HuntConfig, hunt

    recon = ctx.outcomes.get("recon")
    lookup = ((recon.detail.get("lookup") if recon else "") or ctx.config.target)
    strategy = spec.name.split(":", 1)[1]
    config = HuntConfig(
        stages=("search", "certify"),
        strategies=(strategy,),
        certify_depth=ctx.config.depth,
        certify_max_sequences=ctx.config.max_sequences,
        corpus_sequences=ctx.config.corpus_sequences,
        random_runs=ctx.config.random_runs,
        profile=ctx.config.profile,
        actor=ctx.config.actor,
        control_factory=_control_factory(ctx.config),
        control_name=ctx.config.control,
        in_scope=ctx.config.in_scope,
        scope_reference=ctx.config.scope_reference,
        authorization_gate_passed=ctx.config.authorization_gate_passed,
    )
    result = hunt(lookup, config, compatibility=ctx.config.compatibility)
    hypotheses = tuple(
        Hypothesis(
            claim=(f"{certified['invariant_id']} is violated by this sequence "
                   f"({len(certified['witness'])} step(s))"),
            invariant=str(certified["invariant_id"]),
            witness=tuple(dict(step) for step in certified["witness"]),
            actor=ctx.config.actor,
            engine=f"hunt:{strategy}",
            not_proved=_SEARCH_NOT_PROVED,
        )
        for certified in result.certified
    )
    return UnitOutcome(
        unit=spec.name, role=spec.role.value, engine=spec.engine,
        summary=result.verdict_line(),
        detail={
            "strategy": strategy,
            "candidates": len(result.candidates),
            "certified": len(result.certified),
        },
        verdict=("CERTIFIED" if result.certified
                 else "LEADS_ONLY" if result.candidates else "NO_FINDINGS"),
        hypothesis=hypotheses[0] if hypotheses else None,
        hypotheses=hypotheses,
        payload=result.certified,
        depends_on=spec.depends_on,
    )


def _search_source(spec: UnitSpec, ctx: UnitContext) -> UnitOutcome:
    from ..assurance.certify import CertifyConfig, certify

    model = ctx.outcomes.get("model")
    targets = model.payload if model and model.ok else []
    if not targets:
        return UnitOutcome(
            unit=spec.name, role=spec.role.value, engine=spec.engine,
            status="SKIPPED", summary="no modelled contract to search",
            verdict="UNMODELLED", depends_on=spec.depends_on,
        )
    actor = ctx.config.actor or "attacker"
    actor_filter = ("attacker",) if ctx.config.profile == "opportunist" else ()

    def _one(item: tuple[str, Any]) -> dict:
        name, target = item
        certificate = certify(target, CertifyConfig(
            max_depth=ctx.config.depth,
            max_sequences=ctx.config.max_sequences,
            actor=actor,
            actor_filter=actor_filter,
        ))
        return {"contract": name, "target": target, "certificate": certificate}

    results = map_parallel(list(targets), _one, workers=ctx.config.workers)
    searched: list[dict] = []
    errors: list[dict] = []
    for item, outcome in zip(targets, results):
        if outcome.ok:
            searched.append(outcome.value)
        else:
            errors.append({"contract": item[0], "error": outcome.error})
    violations = sum(len(r["certificate"].violations) for r in searched)
    hypotheses = tuple(
        Hypothesis(
            claim=(f"{item['contract']}: {violation['invariant_id']} is violated by "
                   f"this sequence"),
            invariant=str(violation["invariant_id"]),
            witness=tuple(dict(step) for step in violation["minimal_sequence"]),
            actor=actor, engine="assurance.certify",
            not_proved=_SEARCH_NOT_PROVED,
        )
        for item in searched for violation in item["certificate"].violations
    )
    return UnitOutcome(
        unit=spec.name, role=spec.role.value, engine=spec.engine,
        summary=(f"{violations} violation(s) across {len(searched)} contract(s)"
                 + (f", {len(errors)} error(s)" if errors else "")),
        detail={"contracts": [r["contract"] for r in searched],
                "violations": violations, "errors": errors},
        verdict="CERTIFIED" if violations else "NO_FINDINGS",
        hypothesis=hypotheses[0] if hypotheses else None,
        hypotheses=hypotheses,
        payload=searched, depends_on=spec.depends_on,
    )


# --------------------------------------------------------------------------- #
# Challenge (a unit whose job is to falsify another unit's hypothesis)
# --------------------------------------------------------------------------- #

def _challenge(spec: UnitSpec, ctx: UnitContext) -> UnitOutcome:
    from .debate import run_challenge

    return run_challenge(spec, ctx)


def _rejected_fingerprints(ctx: UnitContext) -> set[str]:
    """Every hypothesis a challenge unit rejected, by fingerprint."""
    rejected: set[str] = set()
    for outcome in ctx.outcomes.values():
        if outcome.role != UnitRole.CHALLENGE.value:
            continue
        for row in outcome.detail.get("adjudications", []) or []:
            if row.get("verdict") == "REJECT":
                rejected.add(str(row.get("fingerprint", "")))
    return rejected


def _survives(fingerprint: str, rejected: set[str]) -> bool:
    return not rejected or fingerprint not in rejected


# --------------------------------------------------------------------------- #
# Verify (always a separate unit from the producer)
# --------------------------------------------------------------------------- #

def _verify(spec: UnitSpec, ctx: UnitContext) -> UnitOutcome:
    if getattr(ctx.config, "engine", "") == "evmworld":
        return _verify_evmworld(spec, ctx)
    from ..models import AttackStep
    from ..statespace.explore import Violation
    from ..statespace.verify import IndependentSequenceVerifier, VerifyConfig
    from ..toolchain.enforce import ExecutionTarget, guarded

    config = ctx.config
    rejected = _rejected_fingerprints(ctx)
    findings: list[dict] = []
    for outcome in ctx.outcomes.values():
        if outcome.role != UnitRole.SEARCH.value or not outcome.ok or not outcome.payload:
            continue
        if config.kind == "registry":
            findings.extend(_verify_registry(spec, ctx, outcome, AttackStep, Violation,
                                             IndependentSequenceVerifier, VerifyConfig,
                                             ExecutionTarget, guarded, rejected))
        else:
            findings.extend(_verify_source(spec, ctx, outcome, AttackStep, Violation,
                                           IndependentSequenceVerifier, VerifyConfig,
                                           ExecutionTarget, guarded, rejected))
    verified = sum(1 for f in findings if f["disposition"] == "INDEPENDENTLY_VERIFIED")
    reproduced = sum(1 for f in findings if f["disposition"] == "REPRODUCED")
    return UnitOutcome(
        unit=spec.name, role=spec.role.value, engine=spec.engine,
        summary=(f"{len(findings)} witness(es): {verified} independently verified, "
                 f"{reproduced} reproduced"),
        detail={"findings": findings, "verified": verified, "reproduced": reproduced},
        verdict=("VERIFIED" if verified else "REPRODUCED" if reproduced
                 else "UNVERIFIED"),
        payload=findings, depends_on=spec.depends_on,
    )


def _hypothesis_fingerprint(invariant: str, witness: Any) -> str:
    return Hypothesis(claim="", invariant=invariant,
                      witness=tuple(dict(step) for step in witness)).fingerprint


def _verify_registry(spec: UnitSpec, ctx: UnitContext, outcome: UnitOutcome,
                     AttackStep: Any, Violation: Any, Verifier: Any, VerifyConfig: Any,
                     ExecutionTarget: Any, guarded: Any,
                     rejected: set[str] | None = None) -> list[dict]:
    from ..invariants.engine import attacker_reachable
    from ..invariants.registry import make_target

    config = ctx.config
    recon = ctx.outcomes.get("recon")
    canonical = (recon.detail.get("target") if recon else "") or config.target
    lookup = ((recon.detail.get("lookup") if recon else "") or config.target)
    actor = (recon.detail.get("actor") if recon else "") or ""
    target = make_target(lookup)
    control_factory = _control_factory(config)
    findings: list[dict] = []
    for certified in outcome.payload or []:
        fingerprint = _hypothesis_fingerprint(str(certified["invariant_id"]),
                                              certified["witness"])
        if not _survives(fingerprint, rejected or set()):
            continue
        steps = [AttackStep(**step) for step in certified["witness"]]
        violation = Violation(
            invariant_id=certified["invariant_id"],
            sequence=steps, minimal_sequence=steps, seed=0,
            actor_roles=sorted({s.actor for s in steps}), observed={},
            reachable_by_attacker=attacker_reachable(target, steps, actor),
        )
        verifier = Verifier(lambda: make_target(lookup), VerifyConfig(
            control_factory=control_factory,
            in_scope=config.in_scope,
            scope_reference=config.scope_reference,
            authorization_gate_passed=config.authorization_gate_passed,
            producer_engine="statespace",
            verifier_engine="statespace",
            require_distinct_engine=True,
        ))
        aliases = (lookup,) if lookup != canonical else ()
        with guarded(config.compatibility,
                     ExecutionTarget(name=canonical, aliases=aliases), "crew.verify",
                     grants=(canonical, lookup)):
            result = verifier.verify(violation)
        findings.append({
            "producer": outcome.unit,
            "contract": canonical,
            "invariant_id": certified["invariant_id"],
            "disposition": result.disposition,
            "checks": result.to_dict()["checks"],
            "reasons": result.reasons,
            "independence": result.to_dict()["independence"],
            "reachable_by_attacker": violation.reachable_by_attacker,
        })
    return findings


def _verify_source(spec: UnitSpec, ctx: UnitContext, outcome: UnitOutcome,
                   AttackStep: Any, Violation: Any, Verifier: Any, VerifyConfig: Any,
                   ExecutionTarget: Any, guarded: Any,
                   rejected: set[str] | None = None) -> list[dict]:
    from ..invariants.engine import attacker_reachable

    config = ctx.config
    actor = config.actor or "attacker"
    findings: list[dict] = []
    for item in outcome.payload or []:
        target = item["target"]
        for violation_dict in item["certificate"].violations:
            fingerprint = _hypothesis_fingerprint(
                str(violation_dict["invariant_id"]), violation_dict["minimal_sequence"])
            if not _survives(fingerprint, rejected or set()):
                continue
            steps = [AttackStep(**step) for step in violation_dict["minimal_sequence"]]
            violation = Violation(
                invariant_id=violation_dict["invariant_id"],
                sequence=steps, minimal_sequence=steps, seed=0,
                actor_roles=sorted({s.actor for s in steps}),
                observed=violation_dict.get("observed") or {},
                reachable_by_attacker=attacker_reachable(target, steps, actor),
            )
            verifier = Verifier(target.fresh_instance, VerifyConfig(
                in_scope=config.in_scope,
                scope_reference=config.scope_reference,
                authorization_gate_passed=config.authorization_gate_passed,
                producer_engine="statespace",
                verifier_engine="statespace",
                require_distinct_engine=True,
            ))
            with guarded(config.compatibility,
                         ExecutionTarget(name=target.name), "crew.verify",
                         grants=(target.name,)):
                result = verifier.verify(violation)
            findings.append({
                "producer": outcome.unit,
                "contract": target.name,
                "invariant_id": violation_dict["invariant_id"],
                "disposition": result.disposition,
                "checks": result.to_dict()["checks"],
                "reasons": result.reasons,
                "independence": result.to_dict()["independence"],
                "reachable_by_attacker": violation.reachable_by_attacker,
            })
    return findings


_EVM_SKIP_DIRS = {"lib", "node_modules", "build", "out", "artifacts", "target", "dist",
                  "coverage", ".git", "test", "tests", "script", "scripts", "mock",
                  "mocks", "snapshots", "dev", "cache", "solver", "sdk", "frontend",
                  "backend", "subgraphs", "metadata", "deployments", "docs", "migrations"}
_EVM_EXTS = {".sol", ".vy"}
_CODE_EXTS = {".rs", ".go", ".ts", ".js", ".py", ".move", ".cairo", ".java", ".cs",
              ".php", ".rb", ".kt", ".swift", ".scala", ".dart", ".ex", ".exs", ".pl",
              ".lua", ".zig", ".m", ".mm", ".cpp", ".cc", ".cxx", ".c", ".h", ".hpp",
              ".fc", ".tact", ".func"}


def _evm_target(config) -> tuple[bool, str]:
    """Is this crew target an EVM (Solidity/Vyper) source tree, not merely one that
    *contains* an EVM file?

    evmworld runs EVM bytecode, so its cross-check only applies to an EVM target. A
    registry target is a declarative model with no bytecode; a tree with no EVM files
    is not EVM; and a mixed tree where a non-EVM production language outnumbers EVM is
    refused too -- the cross-check would verify an EVM contract that is not what the
    crew is actually about. Point --source at the EVM contracts instead.
    """
    if not config.source:
        return False, ("--engine evmworld needs --source of a Solidity/Vyper tree, "
                       "not a registry --target (a declarative model has no bytecode)")
    import os
    evm = non_evm = 0
    for root, dirs, files in os.walk(config.source):
        dirs[:] = [d for d in dirs
                   if d.lower() not in _EVM_SKIP_DIRS and not d.startswith(".")]
        for name in files:
            ext = os.path.splitext(name)[1].lower()
            if ext in _EVM_EXTS:
                evm += 1
            elif ext in _CODE_EXTS:
                non_evm += 1
    if evm == 0:
        return False, ("source has no Solidity/Vyper production files; evmworld only "
                       "runs EVM bytecode")
    if non_evm > evm:
        return False, (f"source has {evm} EVM file(s) but {non_evm} non-EVM code file(s); "
                       "evmworld applies to an EVM-first tree -- point --source at the "
                       "EVM contracts")
    return True, f"{evm} EVM file(s), {non_evm} non-EVM"


def _verify_evmworld(spec: UnitSpec, ctx: UnitContext) -> UnitOutcome:
    """Cross-check a bytecode reproduction spec on evmworld (a distinct engine).

    The declarative-model producer and the bytecode interpreter are different
    semantics, so a reproduction here is an independent verification -- not a
    re-run of the same engine. evmworld runs EVM bytecode, so the target must be an
    EVM (Solidity/Vyper) source tree; anything else is refused.
    """
    from .. import semantics as sem
    from ..evm_repro import reproduce

    config = ctx.config
    evm, why = _evm_target(config)
    if not evm:
        return UnitOutcome(
            unit=spec.name, role=spec.role.value, engine=spec.engine,
            status="BLOCKED",
            summary=f"evmworld is an EVM bytecode interpreter; {why}",
            verdict="UNVERIFIED", depends_on=spec.depends_on,
        )
    if not config.repro_spec:
        return UnitOutcome(
            unit=spec.name, role=spec.role.value, engine=spec.engine,
            status="BLOCKED",
            summary="evmworld cross-check needs --repro-spec (a bytecode repro spec)",
            verdict="UNVERIFIED", depends_on=spec.depends_on,
        )
    result = reproduce(config.repro_spec)
    producer_sem = sem.semantics_of("statespace")   # declarative-model
    verifier_sem = sem.semantics_of("evmworld")     # bytecode-interpreter
    distinct = sem.distinct_semantics("statespace", "evmworld")
    if result.reproduced and distinct:
        disposition = "INDEPENDENTLY_VERIFIED"
    elif result.reproduced:
        disposition = "REPRODUCED"
    else:
        disposition = "REJECTED"
    finding = {
        "producer": "statespace",
        "contract": (config.repro_spec or {}).get("name", "bytecode-spec"),
        "invariant_id": (config.repro_spec or {}).get("invariant_id", "evmworld-repro"),
        "disposition": disposition,
        "checks": {"evmworld_repro": result.status},
        "reasons": [result.reason] if result.reason else [],
        "independence": {
            "engine": result.engine,
            "producer_semantics": producer_sem,
            "verifier_semantics": verifier_sem,
            "distinct": bool(distinct),
        },
        "reachable_by_attacker": True,
    }
    verified = 1 if disposition == "INDEPENDENTLY_VERIFIED" else 0
    return UnitOutcome(
        unit=spec.name, role=spec.role.value, engine=spec.engine,
        summary=f"evmworld cross-check: {result.status}",
        detail={"findings": [finding], "verified": verified},
        verdict=("VERIFIED" if verified else "REPRODUCED" if result.reproduced
                 else "UNVERIFIED"),
        payload=[finding], depends_on=spec.depends_on,
    )


# --------------------------------------------------------------------------- #
# Report
# --------------------------------------------------------------------------- #

def _report(spec: UnitSpec, ctx: UnitContext) -> UnitOutcome:
    verify = ctx.outcomes.get("verify")
    findings = verify.payload if verify and verify.ok and verify.payload else []
    verified = [f for f in findings if f["disposition"] == "INDEPENDENTLY_VERIFIED"]
    reproduced = [f for f in findings if f["disposition"] == "REPRODUCED"]
    rejected = [f for f in findings if f["disposition"] in ("REJECTED",
                                                            "INSUFFICIENT_EVIDENCE")]
    if verified:
        summary = f"{len(verified)} independently verified witness(es)"
    elif reproduced:
        summary = (f"{len(reproduced)} witness(es) reproduced in a fresh instance; "
                   f"no distinct engine was recorded, so none is independently verified")
    elif findings:
        summary = f"{len(findings)} witness(es), none reproduced"
    else:
        summary = "no witness to report"
    return UnitOutcome(
        unit=spec.name, role=spec.role.value, engine=spec.engine,
        summary=summary,
        detail={"findings": len(findings), "verified": len(verified),
                "reproduced": len(reproduced), "rejected": len(rejected),
                "dispositions": sorted({f["disposition"] for f in findings})},
        verdict=("VERIFIED" if verified else "REPRODUCED" if reproduced
                 else "UNVERIFIED" if findings else "NO_FINDINGS"),
        payload=findings, depends_on=spec.depends_on,
    )
