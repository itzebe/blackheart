"""Automatic deployment binding: address -> chain -> source -> component -> record.

An operator should not have to hand-assemble the chain facts, the verified
source, the contract name and the compatibility record. This module performs
the join and fails closed when any link is missing:

* a live RPC that answers ``eth_chainId``;
* a deployment whose verified source is *bound* to the deployed runtime;
* a source tree containing the named component;
* a commit and repository for the identity binding;
* a smoke test that the native compiler can build the source.

A record is emitted only when all of those hold. A source that is verified but
not runtime-bound is ``BLOCKED`` -- a verified source is not a semantic
equivalence proof.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

from ..deployed import verify_contract
from ..rpc import resolve_rpc
from ..toolchain import CompatibilityRecord, admit
from ..verified_source import attest
from .equivalence import check_equivalence
from .truth import deployment_truth, local_attestation, validate_deployment_truth
from .solc import compile_sources
from .solidity import scan_source
from .verified import best_contract, source_files

#: Equivalence statuses that still bind the source to the deployment. ``EQUIVALENT``
#: is a byte-identical proof; ``METADATA_ONLY`` matches the code and every
#: selector/layout check and differs only in the CBOR trailer, which records the
#: compiler input rather than any code. Anything else is a real divergence.
BINDING_STATUSES = ("EQUIVALENT", "METADATA_ONLY", "IMMUTABLES_MASKED")


@dataclass
class DeploymentBinding:
    """The result of binding one deployed address to one compatibility record."""

    status: str  # BOUND | BLOCKED
    reason: str = ""
    address: str = ""
    chain_id: Optional[int] = None
    component: str = ""
    commit: str = ""
    repository: str = ""
    truth: dict = field(default_factory=dict)
    record: dict = field(default_factory=dict)
    decision: dict = field(default_factory=dict)
    missing: list[str] = field(default_factory=list)
    source_files: list[str] = field(default_factory=list)
    smoke_test: str = "not-run"
    #: A recompiled-source/deployment equivalence record (selectors, layout,
    #: binding). ``None`` means the check did not run, never "equivalent".
    equivalence: dict = field(default_factory=dict)
    #: "sourcify" (an explorer-verified bundle) or "local-source" (the
    #: operator's tree, proven against the runtime).
    source_origin: str = "sourcify"

    @property
    def bound(self) -> bool:
        return self.status == "BOUND"

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "bound": self.bound,
            "reason": self.reason,
            "address": self.address,
            "chain_id": self.chain_id,
            "component": self.component,
            "commit": self.commit,
            "repository": self.repository,
            "truth": dict(self.truth),
            "record": dict(self.record),
            "decision": dict(self.decision),
            "missing": list(self.missing),
            "source_files": list(self.source_files),
            "smoke_test": self.smoke_test,
            "equivalence": dict(self.equivalence),
            "source_origin": self.source_origin,
        }


def read_source_tree(path: str | Path) -> dict[str, str]:
    """Read a local Solidity file or tree for a deployment binding.

    The same hygiene every reader uses applies (build output, vendored trees and
    harness trees are skipped), so a Foundry test file is never mistaken for the
    deployed contract's source.
    """
    from ..control import load_source_tree

    target = Path(path)
    if target.is_file():
        return {target.name: target.read_text(encoding="utf-8", errors="replace")}
    return load_source_tree(target)


def _blocked(**kwargs: Any) -> DeploymentBinding:
    return DeploymentBinding(status="BLOCKED", **kwargs)


def bind_deployment(
    address: str,
    chain_id: int,
    *,
    repository: str,
    commit: str,
    rpc_url: str = "",
    component: str = "",
    client: Any = None,
    source_client: Any = None,
    recompile: Any = None,
    smoke_test: str = "auto",
    timeout: int = 300,
    include_paths: Iterable[str] = (),
    remappings: Iterable[str] = (),
    equivalence: bool = True,
    local_source: Optional[dict[str, str]] = None,
    compiler: str = "",
    source_origin: str = "",
    source_root: str = "",
    compile_settings: Optional[dict] = None,
    constructor_args: bytes = b"",
    solc_input: str = "",
) -> DeploymentBinding:
    """Bind a deployment to a component and emit a compatibility record.

    ``client`` and ``source_client`` are injectable for tests and for a caller
    that already fetched the chain/source facts. ``recompile`` is passed to the
    runtime-binding step; the default uses the native Solidity compiler.

    When ``equivalence`` is true (the default) the source is recompiled a second
    time and its ABI selectors are compared with the deployment's dispatcher.
    A mismatch blocks the binding: a verified source, and even a bytecode match
    on its own, is not the equivalence evidence a record must carry.
    """
    if not repository.strip():
        return _blocked(address=address, chain_id=chain_id,
                        reason="repository is required for an identity binding",
                        missing=["repository"])
    if not commit.strip():
        return _blocked(address=address, chain_id=chain_id,
                        repository=repository,
                        reason="commit is required for an identity binding; a "
                               "deployment record must name the commit it was verified against",
                        missing=["commit"])

    if not rpc_url:
        resolution = resolve_rpc(str(chain_id), expect_chain_id=chain_id)
        if not resolution.ok:
            return _blocked(address=address, chain_id=chain_id,
                            repository=repository, commit=commit,
                            reason="no live RPC answered eth_chainId: "
                                   + (resolution.error or "unresolved"),
                            missing=["rpc"])
        rpc_url = resolution.url

    settings = dict(compile_settings or {})
    project_root = source_root or None
    if solc_input:
        # The contract's own build input wins over every guess: it carries the
        # sources at the paths their imports name and the settings that change
        # bytecode. A binding from it is the deployment's own build, recompiled.
        from .solc_input import SolcInputError, load_solc_input
        try:
            build = load_solc_input(solc_input, compiler_version=compiler)
        except SolcInputError as exc:
            return _blocked(address=address, chain_id=chain_id,
                            repository=repository, commit=commit,
                            reason=f"the solc build input is unusable: {exc}",
                            missing=["solc_input"])
        local_source = dict(build.sources)
        settings = build.compile_settings()
        compiler = compiler or build.compiler_version
        source_origin = source_origin or "solc-input"
        if not remappings:
            remappings = build.remappings
        # No project root: the input is self-contained, and naming the directory
        # it sits in would make ``compile_sources`` treat it as a project -- whose
        # ``src/`` keying changes the metadata hash and the runtime with it.
    if local_source and not settings and source_root:
        from .solc import discover_compile_settings
        settings = discover_compile_settings(source_root)

    # The runtime comparison must compile the *component*, not every file in the
    # operator's tree: a tree holds files at different pragmas (a 0.8.33 V2
    # contract beside a 0.8.26 legacy one) and compiling all of them fails on a
    # pragma no single compiler satisfies. Its imports still resolve from the
    # whole tree.
    entry_files: tuple[str, ...] = ()
    if local_source and component and not solc_input:
        for path, text in sorted(local_source.items()):
            if any(s.name == component for s in scan_source(text, path)):
                entry_files = (path,)
                break
    truth = deployment_truth(address, rpc_url, client=client,
                             source_client=source_client, recompile=recompile,
                             include_paths=include_paths, remappings=remappings,
                             local_source=local_source, compiler=compiler,
                             source_origin=source_origin,
                             compile_settings=settings, project_root=project_root,
                             entry_files=entry_files, component=component)
    truth_dict = truth.to_dict()
    inferred_settings = dict(
        (truth.runtime_binding or {}).get("compile_settings") or {})
    if inferred_settings:
        # The verified bundle did not record its build settings; the truth step
        # searched for the combination that reproduces the runtime byte-for-byte.
        # Reuse it for the smoke test and the equivalence evidence below.
        settings = {**inferred_settings, **settings}
    ok, why = validate_deployment_truth(truth_dict)
    if not ok:
        return _blocked(address=address, chain_id=chain_id,
                        repository=repository, commit=commit, truth=truth_dict,
                        reason=f"deployment truth is not bound: {why}",
                        missing=["source_bound"])

    # A proxy's code lives in its implementation, so every runtime comparison
    # (smoke test, equivalence) reads the implementation -- whatever the status
    # label says about where the source came from.
    target = (truth.implementation or address) if truth.proxy else address
    if local_source:
        att = local_attestation(chain_id, target, local_source, compiler)
        files = dict(local_source)
        origin = source_origin or "local-source"
    else:
        att = attest(chain_id, target, client=source_client)
        files = source_files(att)
        origin = source_origin or "sourcify"
    if not files:
        return _blocked(address=address, chain_id=chain_id,
                        repository=repository, commit=commit, truth=truth_dict,
                        reason="the verified bundle has no Solidity source",
                        missing=["source"])

    surfaces = tuple(
        contract for path, text in sorted(files.items())
        for contract in scan_source(text, path)
    )
    chosen = None
    if component:
        chosen = next((c for c in surfaces if c.name == component), None)
        if chosen is None:
            return _blocked(address=address, chain_id=chain_id,
                            repository=repository, commit=commit, truth=truth_dict,
                            reason=f"component {component!r} is not in the source tree",
                            missing=["component"],
                            source_files=sorted(files), source_origin=origin)
    else:
        chosen = best_contract(surfaces)
        if chosen is None:
            return _blocked(address=address, chain_id=chain_id,
                            repository=repository, commit=commit, truth=truth_dict,
                            reason="no contract surface was recovered from the verified source",
                            missing=["component"],
                            source_files=sorted(files))
    component = chosen.name

    compiler = truth.source_compiler or att.compiler
    bundle = att.bundle
    compile_root = project_root
    if (compile_root is None and bundle is not None and files
            and not local_source):
        from .truth import _materialise_bundle
        compile_root, remappings = _materialise_bundle(files, remappings)
    opt = settings.get("optimizer", bundle.optimizer if bundle is not None else None)
    opt_runs = settings.get("optimizer_runs",
                            bundle.optimizer_runs if bundle is not None else None)
    via = settings.get("via_ir", bundle.via_ir if bundle is not None else None)
    evm = settings.get("evm_version", bundle.evm_version if bundle is not None else "")
    bhash = settings.get("bytecode_hash",
                         bundle.bytecode_hash if bundle is not None else "")
    cbor = settings.get("cbor_metadata",
                        getattr(bundle, "cbor_metadata", None) if bundle is not None else None)
    reverts = str(settings.get("revert_strings") or "")
    if not remappings and bundle is not None and bundle.remappings:
        remappings = list(bundle.remappings)
    smoke = smoke_test
    smoke_detail = ""
    # A local tree can hold files at different pragmas (a V2 contract at 0.8.33
    # beside a legacy 0.8.26 one), so the build is narrowed to the component's
    # own file; its imports still resolve from the whole tree.
    if local_source and chosen.path in files and not solc_input:
        entry_files = (chosen.path,)
    if smoke == "auto":
        compiled = compile_sources(
            files, compiler=compiler, timeout=timeout,
            entry_files=entry_files,
            include_paths=include_paths, remappings=remappings,
            project_root=compile_root, optimizer=opt, optimizer_runs=opt_runs,
            via_ir=via, evm_version=evm, bytecode_hash=bhash,
            cbor_metadata=cbor, revert_strings=reverts)
        smoke = "passed" if compiled.ok else "failed"
        smoke_detail = compiled.reason
        compiler = compiler or compiled.compiler_version
    if smoke not in ("passed", "failed", "not-run"):
        return _blocked(address=address, chain_id=chain_id, component=component,
                        repository=repository, commit=commit, truth=truth_dict,
                        reason=f"unknown smoke_test value {smoke!r}",
                        missing=["smoke_test"], source_files=sorted(files))
    if smoke != "passed":
        return _blocked(address=address, chain_id=chain_id, component=component,
                        repository=repository, commit=commit, truth=truth_dict,
                        reason=(f"native compiler smoke test is {smoke}; a record "
                                "cannot be bound without a passing smoke test"),
                        missing=["smoke_test"], source_files=sorted(files),
                        smoke_test=smoke)

    equivalence_payload: dict = {}
    if equivalence:
        deployed = verify_contract(target, rpc_url, client=client)
        runtime_text = str(deployed.code or "").removeprefix("0x")
        runtime = bytes.fromhex(runtime_text) if runtime_text else b""
        report = check_equivalence(
            files, runtime, compiler=compiler, timeout=timeout,
            optimizer=opt, optimizer_runs=opt_runs, via_ir=via, evm_version=evm,
            bytecode_hash=bhash, cbor_metadata=cbor, revert_strings=reverts,
            include_paths=include_paths, remappings=remappings,
            project_root=compile_root, entry_files=entry_files,
            contract_name=component,
            constructor_args=constructor_args,
            chain_id=chain_id, contract_address=target)
        equivalence_payload = report.to_dict()
        truth_dict["equivalence"] = equivalence_payload
        if report.status not in BINDING_STATUSES:
            return _blocked(
                address=address, chain_id=chain_id, component=component,
                repository=repository, commit=commit, truth=truth_dict,
                reason=("source is not equivalent to the deployment: "
                        f"{report.status}: {report.detail}"),
                missing=["equivalence"], source_files=sorted(files),
                smoke_test=smoke, equivalence=equivalence_payload)
        if report.status == "METADATA_ONLY":
            # The code body matches and every selector and layout agrees; only the
            # CBOR trailer differs. That binds the source to the deployment (which
            # is what `truth.source_bound` records and what a finding needs) but
            # it is not a byte-identical equivalence proof, so the record says so
            # instead of refusing a binding every real verified source would fail.
            truth_dict["limitations"] = [
                *list(truth_dict.get("limitations") or []),
                "metadata-only binding: the recompiled code matches the deployed "
                "runtime after the metadata tail, which is a binding, not a "
                "byte-identical equivalence proof",
            ]

    limitations = "; ".join(truth.limitations) or "bounded source model; not a proof of safety"
    record = CompatibilityRecord(
        target_component=component,
        language="Solidity",
        language_version=compiler or "unknown",
        framework="Foundry",
        runtime="EVM (verified deployment; no broadcast)",
        tool="Foundry",
        compatibility_evidence="registry:Solidity/Foundry",
        selection_reason=(
            "the verified source is Solidity and Foundry is the registered native "
            "harness; the source is bound to the deployed runtime"),
        expected_coverage=(
            "source-level access control, accounting, arithmetic and invariant "
            "checks on a local harness"),
        known_limitations=limitations,
        smoke_test=smoke,
        repository=repository,
        commit=commit,
    )
    decision = admit(record)
    result = DeploymentBinding(
        status="BOUND" if decision.admitted else "BLOCKED",
        reason=("verified deployment bound to a complete compatibility record"
                if decision.admitted else
                "compatibility record is incomplete: " + "; ".join(decision.reasons)),
        address=address, chain_id=chain_id, component=component,
        commit=commit, repository=repository, truth=truth_dict,
        record=record.to_dict(), decision=decision.to_dict(),
        missing=list(record.missing_fields()),
        source_files=sorted(files), smoke_test=smoke,
        equivalence=equivalence_payload, source_origin=origin,
    )
    if smoke_detail:
        result.reason += f"; smoke: {smoke_detail}"
    return result


def write_binding(binding: DeploymentBinding, path: str) -> None:
    """Write the binding and, when bound, the record as a loadable sidecar."""
    payload = binding.to_dict()
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if binding.bound:
        record_path = target.with_suffix(".record.json")
        record_path.write_text(json.dumps(binding.record, indent=2), encoding="utf-8")
