"""Deep runners: the source-capable techniques the playbook can run itself.

Each runner calls the same API its own command calls, under the same source
authority, and maps that module's result into leads. No engine is added here and
no verdict is upgraded: a HELD hypothesis is not a lead, ``NO_DIVERGENCE`` is a
bounded negative, a relation with no oracle is not a finding, and a bytecode
lead is never a finding.

The uniform signature is ``(root, contract="", *, seconds=0.0, since="",
depth=2)``: a runner with a wall clock of its own spends ``seconds``, every
search runs to ``depth``, and only the delta runner reads ``since``. A runner
that ignores one says so in its docstring.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from .model import AdapterResult, WayLead

#: The nearest modelled objective class for each of the eight formulation levers.
#: The lever is the real classification; the category is presentation.
_LEVER_CATEGORY = {
    "money": "asset-theft",
    "authority": "access-control",
    "delegation": "cross-contract",
    "state": "state-inconsistency",
    "ordering": "ordering-timing",
    "information": "oracle-manipulation",
    "availability": "denial-of-service",
    "input": "auth-bypass",
}

#: Invariant family -> the objective class its break blinds. A family this table
#: does not name is presented as a state inconsistency, never as a guess at a
#: class the taxonomy does not carry.
_FAMILY_CATEGORY = {
    "solvency": "asset-theft",
    "reserve-backing": "asset-theft",
    "outflow": "asset-theft",
    "conservation": "accounting-manipulation",
    "allowance-consumption": "accounting-manipulation",
    "round-trip": "accounting-manipulation",
    "vault-accounting": "accounting-manipulation",
    "cap": "unbacked-debt",
    "supply": "unbacked-debt",
    "authorization": "access-control",
    "unique-binding": "access-control",
    "role-authorization": "access-control",
    "reentrancy": "callback-reentrancy",
    "stale-rate-settlement": "oracle-manipulation",
    "ordering": "ordering-timing",
    "liveness": "denial-of-service",
}

#: The families whose break is a value loss when an ordinary caller reaches it.
_VALUE_FAMILIES = frozenset({
    "solvency", "reserve-backing", "outflow", "conservation",
    "allowance-consumption", "round-trip", "vault-accounting", "cap", "supply",
})

#: A venue class -> the objective class its canonical manipulation belongs to.
_VENUE_CATEGORY = {
    "erc4626": "accounting-manipulation",
    "constant_product": "oracle-manipulation",
    "lending": "oracle-manipulation",
    "perp": "oracle-manipulation",
    "orderbook": "ordering-timing",
    "staking": "accounting-manipulation",
    "bridge": "cross-chain-replay",
    "governance": "governance-manipulation",
}

#: Directories a compiler writes runtime artifacts into (Foundry ``out/``,
#: Hardhat ``artifacts/``, Truffle ``build/``, hardhat-deploy ``deployments/``).
_ARTIFACT_DIRS = ("out", "artifacts", "build", "deployments")
_ARTIFACT_LIMIT = 200
_ARTIFACT_READ = 3
_CONTRACT_CAP = 12


def _authority():
    from ..ingest.source_model import source_authority

    return source_authority()


def _family(inv_id: str) -> str:
    from ..brain.belief import family_of

    return family_of(inv_id)


def artifact_files(root: str, limit: int = _ARTIFACT_LIMIT) -> tuple[str, ...]:
    """Compiled artifacts the tree carries, test artifacts last.

    Only the three directories a compiler writes to are read, so a JSON data file
    beside the source is never mistaken for a build artifact. A Foundry test
    artifact is deprioritised (``.t.sol``/``.s.sol``) because its runtime is the
    test, not the component.
    """
    base = Path(root)
    found: list[tuple[int, str]] = []
    for name in _ARTIFACT_DIRS:
        directory = base / name
        if not directory.is_dir():
            continue
        for path in directory.rglob("*.json"):
            if len(found) >= limit:
                break
            text = str(path)
            found.append((1 if (".t.sol" in text or ".s.sol" in text) else 0, text))
    return tuple(path for _rank, path in sorted(found))


def runtime_artifact(path: str) -> tuple[str, str]:
    """``(contract name, deployed runtime code)`` an artifact records.

    Only ``deployedBytecode`` is read: a creation bytecode is not the component a
    caller reaches, and treating one as the other would describe the constructor.
    Either half is ``""`` when the artifact does not carry it.
    """
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return ("", "")
    if not isinstance(payload, dict):
        return ("", "")
    code = payload.get("deployedBytecode", "")
    if isinstance(code, dict):
        code = code.get("object", "")
    if not isinstance(code, str):
        return ("", "")
    code = code.strip()
    if code and not code.startswith("0x"):
        code = "0x" + code
    name = payload.get("contractName", "")
    return (name if isinstance(name, str) else "",
            code if len(code) > 100 else "")


def _declared_contracts(root: str) -> set[str]:
    """The contract names the tree's own source declares (the model's surface)."""
    from ..control import load_source_tree
    from ..ingest import scan_source

    names: set[str] = set()
    for relative, text in load_source_tree(root).items():
        try:
            surfaces = scan_source(text, relative)
        except Exception:  # noqa: BLE001 -- an unparsable file declares nothing here
            continue
        names.update(surface.name for surface in surfaces if surface.name)
    return names


def model_gaps(root: str, contract: str = "", *, seconds: float = 0.0,
               since: str = "", depth: int = 2) -> AdapterResult:
    """What the model could not read, as the backlog that blinds a class.

    ``seconds``, ``since`` and ``depth`` are part of the uniform signature and
    are unused: a profile has no sequence bound.
    """
    from ..control import load_source_tree
    from ..ingest.model_gap import profile_tree

    # The backlog reader opens Solidity and Vyper contracts. On any other stack
    # it profiled nothing, and `ways` recorded it APPLIED with zero gaps --
    # "modelled 0/0 function(s)" printed beside a model-search witness, which
    # reads as "the model has no backlog here". A technique that read nothing is
    # not a technique that found nothing.
    if not any(path.endswith((".sol", ".vy"))
               for path in load_source_tree(root)):
        return AdapterResult(
            (), "the backlog reader reads Solidity and Vyper only; this tree "
                "carried no contract to profile", False,
            status="NOT_APPLICABLE")
    profile, _profiled = profile_tree(root, contract=contract)
    if not profile.functions_total:
        return AdapterResult(
            (), "the backlog reader opened no function in this tree; a profile "
                "that read nothing is not a clean surface", True)
    leads = tuple(
        WayLead(
            technique="model-gaps",
            title=f"model gap: {gap.construct} x{gap.count}",
            category=(gap.blinds or ("state-inconsistency",))[0],
            location=(gap.examples or (root,))[0],
            evidence="; ".join(gap.examples[:3]) or gap.construct,
            question=("which class does this construct blind, and which reader "
                      "covers it (`blackheart model-gaps --escalate`)?"),
            severity="low",
        )
        for gap in profile.gaps
    )
    note = (f"{profile.statement_gaps} unmodelled statement(s); modelled "
            f"{profile.functions_modelled}/{profile.functions_total} function(s)")
    if profile.unmodelled_functions:
        note += f"; {profile.unmodelled_functions} unmodelled function(s)"
    incomplete = bool(profile.statement_gaps or profile.unmodelled_functions)
    return AdapterResult(leads, note, incomplete)


def formulate_ways(root: str, contract: str = "", *, seconds: float = 0.0,
                   since: str = "", depth: int = 2) -> AdapterResult:
    """The eight levers, each falsified by the strongest engine that can run it.

    ``seconds`` and ``since`` are unused: the search is bounded by ``depth``
    (``--max-depth``, default 2) and its sequence budget, and the playbook's
    wall clock interrupts it from outside.
    """
    from ..formulate import UNTESTABLE, formulate

    with _authority():
        report = formulate(source=root, contract=contract, depth=depth,
                           budget=20_000, widen=1)
    leads = []
    for hypothesis in report.found:
        lever = getattr(hypothesis.lever, "value", str(hypothesis.lever))
        leads.append(WayLead(
            technique="formulate",
            title=f"{lever}: {hypothesis.subject}",
            category=_LEVER_CATEGORY.get(lever, "state-inconsistency"),
            location=(hypothesis.evidence[0] if hypothesis.evidence else report.source),
            evidence="; ".join(hypothesis.evidence) or hypothesis.detail,
            question=hypothesis.claim,
            severity="high" if hypothesis.value_moved else "medium",
        ))
    note = (f"{report.status}; {len(report.found)} falsified of "
            f"{len(report.hypotheses)} hypothesis(es) at depth "
            f"{report.bound.get('depth')}")
    incomplete = any(h.verdict == UNTESTABLE for h in report.hypotheses)
    return AdapterResult(tuple(leads), note, incomplete)


def relations_ways(root: str, contract: str = "", *, seconds: float = 0.0,
                   since: str = "", depth: int = 2) -> AdapterResult:
    """The relations the target's own algebra implies, with their oracle.

    ``seconds`` and ``since`` are unused: the search is bounded by ``depth``
    (``--max-depth``, default 2) and its sequence budget, and the playbook's
    wall clock interrupts it from outside.
    """
    from ..relations import investigate

    with _authority():
        report = investigate(path=root, contract=contract, depth=depth,
                             budget=5_000, cap=8)
    leads = []
    for verdict in report.verdicts:
        if verdict.status not in ("DECLARED", "NAMED", "UNNAMED"):
            continue
        relation = verdict.relation
        sequence = " -> ".join(f"{actor}:{op}" for actor, op in verdict.sequence)
        leads.append(WayLead(
            technique="relations",
            title=f"{relation.kind}: {relation.title} ({verdict.status})",
            category=verdict.category or "state-inconsistency",
            location=f"{report.target}:{relation.rel_id}",
            evidence=verdict.detail or sequence,
            question=("does an ordinary caller reach this state, and does the "
                      "oracle reject it?"),
            severity="high" if verdict.status == "UNNAMED" else "medium",
        ))
    counts: dict[str, int] = {}
    for verdict in report.verdicts:
        counts[verdict.status] = counts.get(verdict.status, 0) + 1
    note = (f"{len(report.verdicts)} relation(s): "
            + ", ".join(f"{status} {count}" for status, count in sorted(counts.items())))
    incomplete = any(v.status in ("UNVERIFIED", "BLIND") for v in report.verdicts)
    return AdapterResult(tuple(leads), note, incomplete)


def metamorphic_ways(root: str, contract: str = "", *, seconds: float = 0.0,
                     since: str = "", depth: int = 2) -> AdapterResult:
    """Relative divergences no invariant expresses: rounding, payout, ordering.

    ``seconds``, ``since`` and ``depth`` are unused: the relation set is
    bounded, and the playbook's wall clock interrupts it from outside.
    """
    from ..ingest.source_model import ModelNotDerivable, derive_model_target
    from ..metamorphic import MetamorphicConfig, run_metamorphic

    try:
        with _authority():
            derived = derive_model_target(root, contract=contract)
            report = run_metamorphic(derived.target, MetamorphicConfig(max_plans=40))
    except ModelNotDerivable as exc:
        return AdapterResult((), f"no executable model to compare: {exc}", True,
                             status="UNAVAILABLE")
    leads = tuple(
        WayLead(
            technique="metamorphic",
            title=f"{result.relation}: {result.actor} ends better",
            category="state-inconsistency",
            location=f"{report.target}:{result.relation}",
            evidence=result.reason or result.description,
            question=("is the asymmetry a rounding direction, a per-call payout "
                      "or a first-mover bonus?"),
            severity="medium",
        )
        for result in report.leads
    )
    note = (f"{report.verdict}; {report.plans_run} of {report.plans_built} "
            "plan(s) ran")
    incomplete = report.verdict == "INCOMPLETE" or bool(report.unevaluable)
    return AdapterResult(leads, note, incomplete)


def model_search(root: str, contract: str = "", *, seconds: float = 0.0,
                 since: str = "", depth: int = 2) -> AdapterResult:
    """The bounded-exhaustive certifier over the derived model.

    The search spends ``seconds`` of wall clock (its own clock, so a truncated run
    is a result rather than an interruption) at depth 2, and reports every
    counterexample with the sequence that reaches it. ``depth`` is the
    sequence bound (``--max-depth``, default 2); ``since`` is unused.
    """
    from ..assurance.certify import CertifyConfig, certify
    from ..ingest.source_model import ModelNotDerivable, derive_model_target

    try:
        with _authority():
            derived = derive_model_target(root, contract=contract)
            certificate = certify(derived.target, CertifyConfig(
                # The pipeline's own default budget: a sequence count is
                # not a wall, so the clock is the stop and the count only
                # bounds a run that would otherwise never end.
                max_depth=depth, max_sequences=200_000,
                time_budget=max(seconds, 0.0)))
    except ModelNotDerivable as exc:
        return AdapterResult((), f"no executable model to search: {exc}", True,
                             status="UNAVAILABLE")
    # One lead per invariant: the certificate keeps up to three witnesses for it,
    # and the shortest attacker-reachable one is the question worth asking.
    best: dict[str, dict] = {}
    for violation in certificate.violations:
        current = best.get(violation["invariant_id"])
        if current is None or (
            violation.get("reachable_by_attacker")
            and not current.get("reachable_by_attacker")
        ) or (violation.get("reachable_by_attacker") == current.get("reachable_by_attacker")
              and violation["length"] < current["length"]):
            best[violation["invariant_id"]] = violation
    leads = []
    for invariant_id, violation in best.items():
        sequence = " -> ".join(
            f"{step['actor']}:{step['action']}"
            for step in violation["minimal_sequence"])
        economic = violation.get("economic") or {}
        profit = economic.get("attacker_profit")
        family = _family(invariant_id)
        reachable = bool(violation.get("reachable_by_attacker"))
        leads.append(WayLead(
            technique="model-search",
            title=(f"{invariant_id} broken in {violation['length']} step(s)"),
            category=_FAMILY_CATEGORY.get(family, "state-inconsistency"),
            location=f"{derived.name}:{invariant_id}",
            evidence=(sequence or "the initial state")
            + (f"; attacker profit {profit}" if profit else ""),
            question=("can an ordinary caller run this sequence, and does the "
                      "witness reproduce on the real code?"),
            severity=("critical" if reachable and family in _VALUE_FAMILIES
                      else "high" if reachable else "medium"),
        ))
    coverage = certificate.model_coverage or {}
    searched = len(derived.target.invariants())
    note = (f"{certificate.method} to depth {certificate.complete_to_depth}; "
            f"{certificate.sequences_tested} sequence(s) against {searched} "
            f"invariant(s); {len(best)} with a witness")
    if certificate.truncated_reason:
        note += f"; truncated: {certificate.truncated_reason}"
    if not searched:
        # A search over no invariant asserts nothing: it is a model gap, and it
        # must never read as a clean result.
        note += ("; the derived model declares no invariant, so there was "
                 "nothing to search for (`blackheart funnel`, `model-gaps`)")
    incomplete = (not searched or not certificate.exhaustive
                  or bool(certificate.unevaluable)
                  or coverage.get("complete") is False)
    return AdapterResult(tuple(leads), note, incomplete)


def manipulation_ways(root: str, contract: str = "", *, seconds: float = 0.0,
                      since: str = "", depth: int = 2) -> AdapterResult:
    """The canonical manipulation of every venue the tree declares, priced.

    The venue, its parameters and its defences are read from the source; an
    undeclared parameter makes the run ``INCOMPLETE``, never a guess.
    ``seconds``, ``since`` and ``depth`` are unused: a scenario is a pure
    simulation, and the tree is capped at twelve contracts (the remainder is
    named).
    """
    from ..manipulation.model import (
        CONTROL_ALSO_VULNERABLE,
        INCOMPLETE,
        LEAD,
        LEAD_UNCONTROLLED,
        UNKNOWN,
        contracts_from_source,
        model_contracts,
        run_model_targets,
    )

    surfaces = contracts_from_source(root)
    if not surfaces:
        return AdapterResult(
            (), "no Solidity/Vyper surface to classify into a venue", True,
            status="NOT_APPLICABLE")
    names = sorted({s.name for s in surfaces if s.name})
    if contract:
        names = [name for name in names if name == contract]
        if not names:
            return AdapterResult(
                (), f"the tree declares no contract named {contract!r}", True,
                status="NOT_APPLICABLE")
    truncated = len(names) > _CONTRACT_CAP
    leads = []
    incomplete = truncated
    modelled = 0
    verdicts: dict[str, int] = {}
    for name in names[:_CONTRACT_CAP]:
        target = model_contracts(surfaces, contract=name)
        if target.protocol_class == UNKNOWN:
            continue
        modelled += 1
        result = run_model_targets(target)
        verdicts[result.verdict] = verdicts.get(result.verdict, 0) + 1
        if result.verdict in (LEAD, LEAD_UNCONTROLLED, CONTROL_ALSO_VULNERABLE):
            run = result.target
            leads.append(WayLead(
                technique="manipulation",
                title=f"{target.protocol_class}: {run.primitive} ({result.verdict})",
                category=_VENUE_CATEGORY.get(target.protocol_class,
                                              "oracle-manipulation"),
                location=f"{target.path}:{target.contract}",
                evidence=run.detail or result.verdict,
                question=("can an ordinary participant move the price this "
                          "settles at, and does the guarded twin reject it?"),
                severity="high" if result.verdict == LEAD else "medium",
            ))
        elif result.verdict == INCOMPLETE:
            incomplete = True
    note = (f"{modelled} venue(s) modelled of {min(len(names), _CONTRACT_CAP)} "
            "contract(s); " + ", ".join(f"{k} {v}" for k, v in sorted(verdicts.items()))
            if verdicts else "no venue class matched any contract")
    if truncated:
        note += f"; {len(names) - _CONTRACT_CAP} contract(s) above the cap not read"
    if not modelled:
        return AdapterResult(tuple(leads), note, True, status="NOT_APPLICABLE")
    return AdapterResult(tuple(leads), note, incomplete)


def reverse_ways(root: str, contract: str = "", *, seconds: float = 0.0,
                 since: str = "", depth: int = 2) -> AdapterResult:
    """A closed component read from the runtime code the tree compiled.

    Only ``deployedBytecode`` is read, and only for a component the tree's own
    source does not declare: a contract whose source is present is read by the
    model, so re-reading its bytecode would restate the source as a heuristic
    lead. What is left is the genuinely closed component -- a deployed dependency
    with no source in the tree. ``seconds``, ``since`` and ``depth`` are unused:
    a CFG walk is bounded by the code size.
    """
    from ..reverse.findings import reverse_report

    artifacts = [(path, *runtime_artifact(path)) for path in artifact_files(root)]
    usable = [(path, name, code) for path, name, code in artifacts if code]
    if not usable:
        return AdapterResult(
            (), "no compiled runtime artifact under out/, artifacts/, build/ or "
                "deployments/ (run the project's build, or `blackheart reverse "
                "--code HEX`)", True, status="UNAVAILABLE")
    declared = _declared_contracts(root)
    closed = [(path, name, code) for path, name, code in usable
              if not name or name not in declared]
    covered = len(usable) - len(closed)
    if not closed:
        return AdapterResult(
            (), f"{covered} artifact(s) belong to components the tree's own source "
                "declares, so the model reads them; no closed component to read",
            False, status="NOT_APPLICABLE")
    leads = []
    incomplete = False
    notes: list[str] = []
    for path, _name, code in closed[:_ARTIFACT_READ]:
        report = reverse_report(code)
        for finding in report.findings:
            leads.append(WayLead(
                technique="reverse",
                title=f"{finding.rule}: {finding.signature or finding.selector}",
                category=finding.category,
                location=f"{path}:{finding.offset:#06x}",
                evidence=finding.evidence,
                question=finding.question,
                severity=finding.severity_hint or "medium",
            ))
        if report.incomplete:
            incomplete = True
            notes.extend(report.incomplete[:2])
    note = (f"{min(len(closed), _ARTIFACT_READ)} of {len(closed)} closed "
            f"component(s) read from bytecode; {len(leads)} lead(s)")
    if len(closed) > _ARTIFACT_READ:
        note += (f"; {len(closed) - _ARTIFACT_READ} above the {_ARTIFACT_READ} "
                 "cap not read")
    if covered:
        note += (f"; {covered} artifact(s) skipped, their source is in the tree "
                 "and the model reads it")
    if notes:
        note += "; incomplete: " + "; ".join(notes)
    return AdapterResult(tuple(leads), note, incomplete)


def _hex_bytes(value: str) -> bytes:
    text = value[2:] if value[:2].lower() == "0x" else value
    try:
        return bytes.fromhex("".join(text.split()))
    except ValueError:
        return b""


def _compile_runtime(path: str, component: str
                     ) -> tuple[dict[str, bytes], dict[str, set[str]], str, str]:
    """Compile a tree under the self-test authority: runtimes, ABIs, tool, reason.

    The gate is the same one every engine runs behind; the component name is the
    operator's (or the region's contract), never a third party's. A build that
    does not parse is reported with the compiler's own words -- never read as a
    clean build.
    """
    from ..ingest.compile import compile_project
    from ..toolchain.enforce import self_test_record

    outcome = compile_project(path, compatibility=self_test_record(),
                              target_component=component,
                              repository="blackheart")
    if not outcome.ok:
        return {}, {}, outcome.tool, outcome.reason or outcome.status
    runtime: dict[str, bytes] = {}
    functions: dict[str, set[str]] = {}
    for name, artifact in outcome.artifacts.items():
        code = _hex_bytes(artifact.runtime_bytecode)
        if code:
            runtime[name] = code
        functions[name] = {str(entry["name"]) for entry in artifact.abi
                           if entry.get("type") == "function"
                           and isinstance(entry.get("name"), str)}
    return runtime, functions, outcome.tool, ""


def _control_root(control_source: str) -> str:
    path = Path(control_source).expanduser()
    return str(path if path.is_dir() else path.parent)


def blindspot_ways(root: str, contract: str = "", *, seconds: float = 0.0,
                   since: str = "", depth: int = 2, target_code: bytes = b"",
                   control_code: bytes = b"", control_source: str = ""
                   ) -> AdapterResult:
    """A differential on the functions the model could not read.

    The blind regions come from the model (``profile_tree_detail``) and the
    calldata from each function's own signature; the comparison runs at the
    bytecode level through ``blindspot.run_campaign``. The two programs come
    from either the operator (``--target-code``/``--control-code``) or this
    layer's own compiler: with ``--control-source`` the target tree and the
    patched twin are compiled under the same self-test authority every deep
    technique runs behind, and a build that does not parse is reported with the
    compiler's words, never read as a clean build. A control is chosen only when
    exactly one compiled contract exposes the region's function; two candidates
    are ambiguous and no candidate is named, never guessed. ``seconds``,
    ``depth`` and ``since`` are unused -- the campaign is bounded by its
    calldata budget.
    """
    from ..blindspot import blind_regions, run_campaign, seed_calldatas
    from ..blindspot.campaign import BLOCKED, UNRESOLVED
    from ..ingest.model_gap import profile_tree_detail

    if not (target_code and control_code) and not control_source:
        return AdapterResult((), (
            "needs a control: supply the patched twin's source "
            "(--control-source PATH) and this layer compiles both, or two "
            "runtime programs (--target-code/--control-code), or run "
            "`blackheart blindspot --source PATH --target-code ... "
            "--control-code ...`"
        ), status="UNAVAILABLE")
    with _authority():
        detail = profile_tree_detail(root, contract=contract, limit=200)
        regions = blind_regions(root, contract=contract, limit=200, detail=detail)
    if not regions:
        return AdapterResult((), "no blind region: every reachable function was "
                             "modelled")

    notes: list[str] = []
    controls: dict[str, bytes] = {}
    if target_code and control_code:
        # The operator supplied both programs; the one control serves the region
        # whose function both were built for.
        target_runtime = {region.contract: target_code for region in regions}
        controls = {region.function: control_code for region in regions}
        notes.append("runtime programs supplied by the operator")
    else:
        with _authority():
            target_runtime, _, tool, reason = _compile_runtime(
                root, contract or regions[0].contract)
            if not target_runtime:
                return AdapterResult((), f"the target tree did not compile: {reason}",
                                     status="UNAVAILABLE")
            control_runtime, control_functions, ctool, creason = _compile_runtime(
                _control_root(control_source), Path(control_source).stem)
            if not control_runtime:
                return AdapterResult((), (
                    f"the control tree did not compile: {creason}"),
                    status="UNAVAILABLE")
        notes.append(
            f"compiled {len(target_runtime)} target contract(s) with {tool} and "
            f"{len(control_runtime)} control contract(s) with {ctool}")
        unresolved: list[str] = []
        for region in regions:
            candidates = [name for name, exposed in control_functions.items()
                          if region.function in exposed and name in control_runtime]
            if len(candidates) == 1:
                controls[region.function] = control_runtime[candidates[0]]
            elif len(candidates) > 1:
                unresolved.append(
                    f"{region.label()}: {len(candidates)} control contracts "
                    f"expose {region.function} ({', '.join(sorted(candidates))})")
            else:
                unresolved.append(
                    f"{region.label()}: no compiled control exposes "
                    f"{region.function}")
        if unresolved:
            notes.append("; ".join(unresolved))

    leads: list[WayLead] = []
    checked = 0
    diverged = 0
    compared = 0
    unresolved_region = False
    for region in regions:
        code = target_runtime.get(region.contract)
        control = controls.get(region.function)
        if not code or not control:
            unresolved_region = True
            continue
        surface = detail.registry.get(region.contract)
        if surface is None:
            continue
        seeds = list(seed_calldatas(region, surface, budget=64))
        if not seeds:
            continue
        compared += 1
        result = run_campaign(code, control, regions=(region,), calldatas=seeds)
        checked += result.checked
        if result.status in (UNRESOLVED, BLOCKED):
            unresolved_region = True
            continue
        if not result.divergences:
            continue
        diverged += len(result.divergences)
        kinds = ", ".join(sorted({d["kind"] for d in result.divergences}))
        leads.append(WayLead(
            technique="blindspot",
            title=f"divergence in {region.label()} ({kinds})",
            category="state-inconsistency",
            location=f"{region.path}:{region.line}" if region.path else region.label(),
            evidence=(f"{len(result.divergences)} of {result.checked} calldata "
                      f"differ between the target and its control, first "
                      f"{result.divergences[0]['calldata']}"),
            question=(
                "the model cannot read this function, and the patched twin "
                "behaves differently on the same calldata: which behaviour is "
                "the one a caller gets?"
            ),
            severity="high",
        ))
    note = "; ".join(notes)
    # The campaign's own status is a verdict, not a run status: the playbook's
    # vocabulary is APPLIED / UNAVAILABLE, and the verdict travels in the note so
    # a divergence never reads as an incomplete run.
    if leads:
        return AdapterResult(tuple(leads), (
            f"DIVERGENCE in a blind region: {diverged} of {checked} calldata "
            f"differ between target and control ({note})"))
    if unresolved_region and not compared:
        return AdapterResult((), f"UNRESOLVED — no region had both programs "
                             f"({note})", status="UNAVAILABLE")
    return AdapterResult((), (
        f"not found within budget ({checked} calldata over {compared} "
        f"region(s)): the region is unmodelled, so this is not a clean result"
        + (f" ({note})" if note else "")))


def delta_ways(root: str, contract: str = "", *, seconds: float = 0.0,
               since: str = "", depth: int = 2) -> AdapterResult:
    """The changed surface since ``since``; the playbook attributes leads to it.

    A delta needs a ref to compare against: without one the run is
    ``NOT_APPLICABLE`` with the reason, never a silent whole-tree audit. The
    changed surface is information, not a gate -- the other techniques still
    reason over the whole model. ``seconds``, ``contract`` and ``depth`` are
    unused.
    """
    from ..delta_audit import compute_delta

    if not since:
        return AdapterResult(
            (), "needs --since REF: a delta attacks the change, and a cold run "
                "is the whole tree", False, status="NOT_APPLICABLE")
    surface = compute_delta(root, since)
    if surface.cold:
        return AdapterResult((), surface.detail or f"{since} is a cold run", True,
                             status="UNAVAILABLE")
    if not surface.files:
        return AdapterResult((), surface.detail or f"no change since {since}", True)
    return AdapterResult((), surface.detail, False, surface=surface.files)


#: The techniques that run their own engine under ``--deep``.
DEEP_RUNNERS: dict[str, Callable[..., AdapterResult]] = {
    "model-search": model_search,
    "formulate": formulate_ways,
    "relations": relations_ways,
    "metamorphic": metamorphic_ways,
    "manipulation": manipulation_ways,
    "model-gaps": model_gaps,
    "reverse": reverse_ways,
    "delta": delta_ways,
}

#: The technique whose result carries the changed surface the playbook attributes.
DELTA_TECHNIQUE = "delta"
