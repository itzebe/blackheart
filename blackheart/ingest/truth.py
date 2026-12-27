"""One record for deployment truth: chain facts, proxy, and verified source.

``deployed`` answers "is there code at this address"; ``attest`` answers "does a
verified source exist". This module joins them without blurring the difference:

* ``BYTECODE_ONLY`` -- real code, no verified source;
* ``SOURCE_VERIFIED`` -- the proxy/target itself has verified source;
* ``IMPLEMENTATION_VERIFIED`` -- a proxy's implementation has verified source;
* ``UNVERIFIED`` -- no code was read;
* ``UNAVAILABLE`` -- the chain read failed.

A verified source is not a semantic equivalence proof. The record carries the
compiler and the source fingerprint, and says so.
"""

from __future__ import annotations

import hashlib
import json
import tempfile

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

from ..deployed import DeployedContract, verify_contract
from ..verified_source import Attestation, attest
from ..watch.source import SourceBundle
from .verified import _solidity_files, bind_verified_source

STATUSES = ("UNAVAILABLE", "UNVERIFIED", "BYTECODE_ONLY", "SOURCE_VERIFIED",
            "IMPLEMENTATION_VERIFIED")

#: Runtime-binding statuses that prove the recompiled source is the deployed code.
BOUND_STATUSES = ("EXACT", "METADATA_ONLY", "IMMUTABLES_MASKED")


def _runtime_bytes(code: str) -> Optional[bytes]:
    text = (code or "").removeprefix("0x")
    if not text:
        return None
    try:
        return bytes.fromhex(text)
    except ValueError:
        return None


@dataclass
class DeploymentTruth:
    status: str
    address: str = ""
    chain_id: Optional[int] = None
    block_number: Optional[int] = None
    code_sha256: str = ""
    code_size: int = 0
    proxy: bool = False
    proxy_kind: str = ""
    implementation: str = ""
    admin: str = ""
    source_status: str = ""
    source_compiler: str = ""
    source_fingerprint: str = ""
    source_files: list[str] = field(default_factory=list)
    implementation_source_status: str = ""
    source_bound: bool = False
    implementation_source_bound: bool = False
    runtime_binding: dict = field(default_factory=dict)
    implementation_runtime_binding: dict = field(default_factory=dict)
    #: The equivalence evidence: ABI selectors, storage layout and AST digest
    #: compared between the source and the runtime. A binding proves the code
    #: matches; this says how much of the source's shape it could confirm.
    equivalence: dict = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)
    #: Where the source came from: "sourcify" (an explorer-verified bundle) or
    #: "local-source" (the operator's tree, proven against the runtime).
    source_origin: str = ""
    #: The compiler settings the recompile used, so the evidence says how the
    #: runtime was reproduced rather than only that it was.
    compile_settings: dict = field(default_factory=dict)

    @property
    def has_verified_source(self) -> bool:
        return self.status in ("SOURCE_VERIFIED", "IMPLEMENTATION_VERIFIED")

    @property
    def equivalent(self) -> bool:
        """Whether the source was proven equivalent, not merely bound."""
        return str(self.equivalence.get("status") or "") == "EQUIVALENT"

    def to_dict(self) -> dict:
        return {
            "status": self.status, "address": self.address,
            "chain_id": self.chain_id, "block_number": self.block_number,
            "code_sha256": self.code_sha256, "code_size": self.code_size,
            "proxy": self.proxy, "proxy_kind": self.proxy_kind,
            "implementation": self.implementation, "admin": self.admin,
            "source_status": self.source_status,
            "source_compiler": self.source_compiler,
            "source_fingerprint": self.source_fingerprint,
            "source_files": list(self.source_files),
            "implementation_source_status": self.implementation_source_status,
            "source_bound": self.source_bound,
            "implementation_source_bound": self.implementation_source_bound,
            "runtime_binding": dict(self.runtime_binding),
            "implementation_runtime_binding": dict(self.implementation_runtime_binding),
            "equivalence": dict(self.equivalence),
            "equivalent": self.equivalent,
            "has_verified_source": self.has_verified_source,
            "source_origin": self.source_origin,
            "compile_settings": dict(self.compile_settings),
            "limitations": list(self.limitations),
            "note": "verified source is not a semantic equivalence proof",
        }


def _source_fields(att: Optional[Attestation]) -> tuple[str, str, str, list[str]]:
    if att is None:
        return "", "", "", []
    fingerprint = ""
    if att.bundle is not None and att.verified:
        fingerprint = att.bundle.fingerprint()
    return att.status, att.compiler, fingerprint, list(att.files)


def truth_for_deployment(
    deployed: DeployedContract,
    *,
    attestation: Optional[Attestation] = None,
    implementation_attestation: Optional[Attestation] = None,
    runtime_binding: Any = None,
    implementation_runtime_binding: Any = None,
    equivalence: Any = None,
    source_origin: str = "",
) -> DeploymentTruth:
    """Join deployment facts with an already-fetched attestation (no network).

    ``runtime_binding`` is the result of recompiling the verified source and
    comparing it with the deployed runtime. Without it the source may be
    ``SOURCE_VERIFIED`` but ``source_bound`` stays false: a truth record is not a
    semantic-equivalence proof until the runtime comparison succeeds.
    """
    if not deployed.verified:
        status = "UNAVAILABLE" if deployed.limitations else "UNVERIFIED"
        return DeploymentTruth(status, deployed.address, deployed.chain_id,
                               deployed.block_number, deployed.code_sha256,
                               deployed.code_size, deployed.proxy,
                               deployed.proxy_kind, deployed.implementation,
                               deployed.admin, limitations=list(deployed.limitations))
    source_status, compiler, fingerprint, files = _source_fields(attestation)
    impl_status, _, _, _ = _source_fields(implementation_attestation)
    binding = runtime_binding.to_dict() if hasattr(runtime_binding, "to_dict") else (
        dict(runtime_binding) if isinstance(runtime_binding, dict) else {})
    impl_binding = (implementation_runtime_binding.to_dict()
                    if hasattr(implementation_runtime_binding, "to_dict")
                    else (dict(implementation_runtime_binding)
                          if isinstance(implementation_runtime_binding, dict) else {}))
    equiv = (equivalence.to_dict() if hasattr(equivalence, "to_dict")
             else (dict(equivalence) if isinstance(equivalence, dict) else {}))
    source_bound = bool(binding.get("status") in BOUND_STATUSES)
    impl_source_bound = bool(impl_binding.get("status") in BOUND_STATUSES)
    if source_status == "verified":
        status = "SOURCE_VERIFIED"
    elif deployed.proxy and impl_status == "verified":
        status = "IMPLEMENTATION_VERIFIED"
    else:
        status = "BYTECODE_ONLY"
    limitations = list(deployed.limitations)
    if status == "BYTECODE_ONLY":
        limitations.append("no verified source was found for this deployment")
    if deployed.proxy and impl_status != "verified":
        limitations.append("the proxy implementation has no verified source")
    if source_origin == "local-source":
        limitations.append(
            "the source is the operator's local tree, not an explorer-verified "
            "bundle; the runtime comparison is the evidence, and it proves "
            "identity, not safety")
    if equiv and equiv.get("status") and equiv.get("status") != "EQUIVALENT":
        limitations.append("the source is bound but not equivalent: "
                           + str(equiv.get("status")).lower()
                           + (" -- " + str(equiv.get("detail")) if equiv.get("detail") else ""))
    return DeploymentTruth(
        status, deployed.address, deployed.chain_id, deployed.block_number,
        deployed.code_sha256, deployed.code_size, deployed.proxy,
        deployed.proxy_kind, deployed.implementation, deployed.admin,
        source_status, compiler, fingerprint, files, impl_status, source_bound,
        impl_source_bound, binding, impl_binding, equiv, limitations,
        source_origin,
    )


def local_attestation(chain_id: int, address: str, files: dict[str, str],
                      compiler: str = "") -> Attestation:
    """Treat an operator-supplied source tree as the verified source.

    The attestation says ``verified`` because the caller vouches for the tree;
    it is not a claim that an explorer published it. The binding step then has
    to prove the tree reproduces the deployed runtime before a truth record is
    valid, which is the evidence that matters.
    """
    bundle = SourceBundle(
        chain_id=chain_id, address=address.lower(), ok=True, status="verified",
        files=dict(files), match="local-source", compiler=compiler,
        compiler_version=compiler)
    return Attestation(chain_id, address.lower(), "verified", bundle=bundle,
                       files=sorted(files), compiler=compiler,
                       reason="the source is the operator's local tree")


_INFER_VIA_IR = (True, False)
_INFER_BYTECODE_HASH = ("none", "ipfs")
_INFER_OPTIMIZER = ((True, 1000000), (True, 200), (False, None))


def _inference_candidates(base_settings: dict) -> list[dict]:
    """Bounded, ordered compiler-setting candidates for a byte-identical bind.

    Only settings that change bytecode are varied; a value the bundle or caller
    already pinned is honoured. The order tries a via-ir / ``bytecodeHash: none``
    build (Permit2) and the Sourcify default first.
    """
    base = dict(base_settings or {})
    via_known = base.get("via_ir") is not None
    hash_known = bool(str(base.get("bytecode_hash") or ""))
    opt_known = base.get("optimizer") is not None
    if via_known and hash_known and opt_known:
        return []
    via_vals = (base["via_ir"],) if via_known else _INFER_VIA_IR
    hash_vals = (base["bytecode_hash"],) if hash_known else _INFER_BYTECODE_HASH
    opt_vals: tuple[tuple[bool, Optional[int]], ...]
    if opt_known:
        if base["optimizer"]:
            runs = base.get("optimizer_runs")
            opt_vals = (((True, runs),) if runs is not None
                        else ((True, 1000000), (True, 200)))
        else:
            opt_vals = ((False, None),)
    else:
        opt_vals = _INFER_OPTIMIZER
    out: list[dict] = []
    for via in via_vals:
        for bhash in hash_vals:
            for opt, runs in opt_vals:
                cand = {**base, "via_ir": via, "bytecode_hash": bhash,
                        "optimizer": opt}
                if runs is None:
                    cand.pop("optimizer_runs", None)
                else:
                    cand["optimizer_runs"] = runs
                out.append(cand)
    return out


def infer_compile_settings(base_settings: dict, probe: Any, *,
                           max_attempts: int = 16,
                           prefer: Optional[dict] = None) -> tuple[Optional[dict], Any]:
    """Return ``(settings, report)`` for the first byte-identical recompile.

    ``probe(settings)`` returns the equivalence report when the candidate binds
    byte-identically (``EXACT``) and ``None`` otherwise. A verified bundle does
    not always record its ``compilerSettings``; rather than degrade to
    ``METADATA_ONLY``/``STALE_SOURCE``, try a small ordered matrix over the
    settings that change bytecode. Honest: if none reproduces the runtime within
    ``max_attempts``, returns ``(None, None)`` and the caller keeps its degrade.

    ``base_settings`` are *pinned*: a value set there is never varied. ``prefer``
    is a whole candidate tried first and then left behind -- a project's own
    foundry.toml is a good first guess, not a pin, because the deployment may
    have been built by a different pipeline (measured: four Ethos contracts whose
    deployed runtime is 7-84% larger than the tree's via-ir build).
    """
    candidates = _inference_candidates(base_settings)
    if prefer:
        candidates = [dict(prefer)] + [c for c in candidates if c != prefer]
    for index, candidate in enumerate(candidates):
        if index >= max_attempts:
            break
        result = probe(candidate)
        if result is not None:
            return candidate, result
    return None, None


def _binding_and_equivalence(
    files: dict[str, str],
    runtime: bytes,
    *,
    compiler: str = "",
    include_paths: Iterable[str] = (),
    remappings: Iterable[str] = (),
    compile_settings: Optional[dict] = None,
    project_root: Any = None,
    entry_files: Iterable[str] = (),
    contract_name: str = "",
    chain_id: int = 0,
    contract_address: str = "",
) -> tuple[dict, Any]:
    """One compile: the runtime binding and the equivalence evidence together.

    ``check_equivalence`` compiles the source, binds it to the runtime and then
    compares ABI selectors, storage layout and the AST digest. A binding says
    the code matches; the equivalence report says how much of the source's shape
    that match could confirm, and it refuses to call a metadata-only match
    equivalent. A missing compiler is a named gap, never a silent success.

    ``compile_settings`` carries the project's own compiler settings (optimizer,
    runs, ``via_ir``, evm version) so a ``via-ir`` deployment reproduces; the
    remapping roots resolve against ``project_root`` (the source tree), not the
    process working directory.
    """
    from .equivalence import check_equivalence

    settings = dict(compile_settings or {})
    settings.pop("solc", None)  # the pragma resolver already selects the version
    report = check_equivalence(files, runtime, compiler=compiler,
                               include_paths=include_paths, remappings=remappings,
                               project_root=project_root, entry_files=entry_files,
                               contract_name=contract_name,
                               chain_id=chain_id,
                               contract_address=contract_address, **settings)
    binding = dict(report.binding or {})
    if not binding:
        binding = {"status": report.status, "detail": report.detail}
    status = str(binding.get("status") or report.status)
    if status not in ("EXACT", "METADATA_ONLY"):
        def probe(candidate: dict) -> Any:
            rep = check_equivalence(
                files, runtime, compiler=compiler, include_paths=include_paths,
                entry_files=entry_files, contract_name=contract_name,
                remappings=remappings, project_root=project_root,
                chain_id=chain_id, contract_address=contract_address, **candidate)
            got = str((rep.binding or {}).get("status") or rep.status)
            return rep if got == "EXACT" else None

        pinned = {k: settings[k] for k in ("evm_version",) if k in settings}
        won, exact = infer_compile_settings(pinned, probe, prefer=settings)
        if won is not None:
            report = exact
            binding = dict(report.binding or {}) or {
                "status": report.status, "detail": report.detail}
            binding["compile_settings"] = {
                key: won[key] for key in
                ("optimizer", "optimizer_runs", "via_ir", "evm_version",
                 "bytecode_hash") if key in won}
    return binding, report


def _effective_compile_settings(att, compile_settings, remappings):
    """Settings a recompile needs to reproduce the deployed build.

    The caller's project settings win; the verified bundle's own compilation
    settings fill whatever the caller did not set, so a Sourcify-only bind (no
    local foundry.toml) still reproduces a via-ir / ``bytecode_hash="none"``
    build from the metadata the explorer recorded at verification time.
    """
    settings = dict(compile_settings or {})
    remaps = tuple(remappings)
    bundle = getattr(att, "bundle", None)
    if bundle is not None:
        for key in ("optimizer", "optimizer_runs", "via_ir", "evm_version",
                    "bytecode_hash"):
            val = getattr(bundle, key, None)
            if val not in (None, "") and key not in settings:
                settings[key] = val
        if not remaps and getattr(bundle, "remappings", ()):
            remaps = tuple(bundle.remappings)
    return settings, remaps


def _materialise_bundle(files: dict[str, str], remappings: Iterable[str]):
    """Write a verified bundle to a temp project so a nested import resolves.

    The bundle carries every file the deployed build used at the path its own
    imports expect. Writing them to a real project root -- with a foundry.toml
    that names the bundle's own remappings -- lets the recompile resolve
    ``solmate/...`` and ``lib/...`` exactly as the deployed build did: the same
    path a ``--source`` bind takes, with no local checkout. The Foundry-style
    ``:name=target`` remappings are normalised to ``name=target`` for solc.
    """
    root = Path(tempfile.mkdtemp(prefix="blackheart-bundle-"))
    for path, text in files.items():
        target = root / str(path).lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    normalised = tuple(r[1:] if r.startswith(":") else r for r in remappings)
    lines = ["[profile.default]", 'src = "src"', 'test = "test"', 'out = "out"']
    if normalised:
        lines.append("remappings = ["
                     + ", ".join(json.dumps(r) for r in normalised) + "]")
    (root / "foundry.toml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return root, normalised


def deployment_truth(
    address: str,
    rpc_url: str,
    *,
    at_block: Optional[int] = None,
    client: Any = None,
    source_client: Any = None,
    bind_runtime: bool = True,
    recompile: Any = None,
    include_paths: Iterable[str] = (),
    remappings: Iterable[str] = (),
    local_source: Optional[dict[str, str]] = None,
    compiler: str = "",
    source_origin: str = "",
    compile_settings: Optional[dict] = None,
    project_root: Any = None,
    entry_files: Iterable[str] = (),
    component: str = "",
) -> DeploymentTruth:
    """Read chain facts and verified source, without sending a transaction.

    When ``bind_runtime`` is true (the default) the verified source is
    recompiled and compared with the deployed runtime. A missing compiler or a
    failed build is recorded as a binding status, never hidden; only an
    ``EXACT`` or ``METADATA_ONLY`` match sets ``source_bound``.
    """
    deployed = verify_contract(address, rpc_url, at_block=at_block, client=client)
    if not deployed.verified or deployed.chain_id is None:
        return truth_for_deployment(deployed)
    # An operator's tree is the *implementation* a proxy delegates to, so the
    # runtime it must reproduce is the implementation's, never the proxy shell:
    # a 76-byte delegate-forwarder "mismatches" every implementation source.
    bind_address = address
    runtime = _runtime_bytes(deployed.code)
    if local_source and deployed.proxy and deployed.implementation:
        impl_deployed = verify_contract(deployed.implementation, rpc_url,
                                        at_block=at_block, client=client)
        impl_runtime = _runtime_bytes(impl_deployed.code)
        if impl_runtime:
            runtime = impl_runtime
            bind_address = deployed.implementation
    if local_source:
        att = local_attestation(deployed.chain_id, bind_address, local_source,
                                compiler)
        source_origin = source_origin or "local-source"
    else:
        att = attest(deployed.chain_id, address, client=source_client)
    impl_att = None
    if deployed.proxy and deployed.implementation:
        impl_att = attest(deployed.chain_id, deployed.implementation,
                          client=source_client)
    runtime_binding: Any = None
    equivalence: Any = None
    if bind_runtime and runtime and att.verified:
        files = _solidity_files(att)
        effective_settings, effective_remappings = _effective_compile_settings(
            att, compile_settings, remappings)
        bind_root = project_root
        if (bind_root is None and not local_source
                and att.bundle is not None and files):
            bind_root, effective_remappings = _materialise_bundle(
                files, effective_remappings)
        if recompile is None and files:
            runtime_binding, equivalence = _binding_and_equivalence(
                files, runtime, compiler=att.compiler,
                include_paths=include_paths, remappings=effective_remappings,
                compile_settings=effective_settings, project_root=bind_root,
                entry_files=entry_files, contract_name=component,
                chain_id=deployed.chain_id, contract_address=bind_address)
        else:
            runtime_binding = bind_verified_source(
                att, runtime, recompile=recompile,
                include_paths=include_paths, remappings=remappings)
    impl_binding = None
    if bind_runtime and deployed.proxy and deployed.implementation and impl_att is not None:
        impl_deployed = verify_contract(deployed.implementation, rpc_url,
                                        at_block=at_block, client=client)
        impl_runtime = _runtime_bytes(impl_deployed.code)
        if impl_deployed.verified and impl_runtime:
            impl_binding = bind_verified_source(
                impl_att, impl_runtime, recompile=recompile,
                include_paths=include_paths, remappings=remappings)
    return truth_for_deployment(
        deployed, attestation=att, implementation_attestation=impl_att,
        runtime_binding=runtime_binding,
        implementation_runtime_binding=impl_binding,
        equivalence=equivalence,
        source_origin=source_origin,
    )


def truth_from_local_source(
    address: str,
    chain_id: int,
    files: dict[str, str],
    runtime: bytes,
    *,
    block: Optional[int] = None,
    recompile: Any = None,
    include_paths: Iterable[str] = (),
    remappings: Iterable[str] = (),
    project_root: Any = None,
    compile_settings: Optional[dict] = None,
) -> DeploymentTruth:
    """Bind an operator's local tree to a runtime the caller already holds.

    The source pipeline's counterpart of :func:`deployment_truth`: the operator
    names a deployed address, the tree is not an explorer bundle, and the
    runtime comparison is the whole evidence. It is what makes ``deployment
    bind`` the default path from a source witness, so a source run against a
    named address carries a real runtime binding instead of silently omitting
    one. Read-only; no transaction path exists here.

    ``project_root`` is the tree the runtime was built from, and its declared
    compiler settings are applied to the recompile (``optimizer``, runs,
    ``via_ir``, evm version, metadata hash). Without them a Foundry project that
    enables the optimizer -- or pins an EVM version -- never reproduces its own
    deployment, and the honest ``MISMATCH`` it reports is an artefact of the
    settings, not of the source. ``compile_settings`` overrides the discovery
    for a caller that already knows them.
    """
    if not runtime:
        deployed = DeployedContract(
            address=address.lower(), chain_id=chain_id, block_number=block,
            verified=False,
            limitations=["no runtime code was read from the deployment"],
        )
        return truth_for_deployment(deployed)
    deployed = DeployedContract(
        address=address.lower(), chain_id=chain_id, block_number=block,
        code="0x" + runtime.hex(),
        code_sha256=hashlib.sha256(runtime).hexdigest(),
        code_size=len(runtime), is_contract=True, verified=True,
    )
    att = local_attestation(chain_id, address, files)
    if recompile is not None:
        binding = bind_verified_source(
            att, runtime, recompile=recompile, include_paths=include_paths,
            remappings=remappings).to_dict()
        equivalence = None
    else:
        settings = dict(compile_settings or {})
        if not settings and project_root is not None:
            from .solc import discover_compile_settings

            settings = dict(discover_compile_settings(project_root))
        binding, equivalence = _binding_and_equivalence(
            files, runtime, include_paths=include_paths, remappings=remappings,
            compile_settings=settings or None,
            project_root=project_root if project_root is not None else None)
        truth = truth_for_deployment(
            deployed, attestation=att, runtime_binding=binding,
            equivalence=equivalence, source_origin="local-source")
        # The evidence must say how the runtime was reproduced. A tree whose
        # settings were not declared still binds, because the bind infers them,
        # and then the *inferred* set is what the record carries -- an empty
        # ``compile_settings`` beside an EXACT binding hides the one fact an
        # independent reviewer needs to re-run the compile.
        truth.compile_settings = settings or dict(
            binding.get("compile_settings") or {})
        return truth
    return truth_for_deployment(
        deployed, attestation=att, runtime_binding=binding,
        equivalence=equivalence, source_origin="local-source")


#: The liveness status of a web target: the live service answered the
#: reproduction. It is the web analogue of ``SOURCE_VERIFIED`` for a contract,
#: and it is deliberately a different status so the two can never be confused.
WEB_SERVICE_VERIFIED = "WEB_SERVICE_VERIFIED"


def validate_web_service_truth(payload: Any) -> tuple[bool, str]:
    """Whether a web truth record proves a live service answered a reproduction.

    The record must name the URL, the request method, the observed response
    status, a SHA-256 of the response body, when it was observed, and the
    evidence id that holds the raw exchange. It proves the service answered
    *this* request; it does not prove the service is vulnerable, and it says
    nothing about any contract.
    """
    if not isinstance(payload, dict) or not payload:
        return False, "no web service truth record"
    if str(payload.get("kind") or "") != "web":
        return False, "not a web service truth record"
    if str(payload.get("status") or "") != WEB_SERVICE_VERIFIED:
        return False, f"web service truth status is {payload.get('status') or 'missing'}"
    if not str(payload.get("url") or "").strip():
        return False, "web service truth has no url"
    if str(payload.get("method") or "").upper() not in ("GET", "POST", "HEAD", "OPTIONS"):
        return False, "web service truth has no request method"
    status = payload.get("response_status")
    if not isinstance(status, int) or status <= 0:
        return False, "web service truth has no observed response status"
    if not str(payload.get("response_sha256") or "").strip():
        return False, "web service truth has no response body hash"
    if not str(payload.get("observed_at") or "").strip():
        return False, "web service truth has no observation time"
    if not str(payload.get("evidence_id") or "").strip():
        return False, "web service truth has no evidence id"
    return True, (
        f"the service answered {payload.get('method')} {payload.get('url')} with "
        f"HTTP {status} (sha256 {str(payload.get('response_sha256'))[:12]})")


def validate_target_truth(payload: Any) -> tuple[bool, str]:
    """Validate a truth record for either kind of target.

    A web finding has no runtime bytecode, so its truth record is a live service
    observation. A contract finding keeps the strict source-to-runtime check.
    The dispatch is explicit so neither path can accept the other's record.
    """
    if isinstance(payload, dict) and str(payload.get("kind") or "") == "web":
        return validate_web_service_truth(payload)
    return validate_deployment_truth(payload)


def validate_deployment_truth(payload: Any) -> tuple[bool, str]:
    """Whether a deployment-truth record proves source-to-runtime identity.

    A record passes only when it names an address and chain, carries verified
    source, and a recompilation reproduced the deployed runtime. A source-only
    attestation, a bytecode-only record, a mismatch and a failed build all fail
    closed. The check is deliberately narrow: it proves the source matches the
    runtime, not that the runtime is safe.
    """
    if not isinstance(payload, dict) or not payload:
        return False, "no deployment truth record"
    status = str(payload.get("status") or "")
    if status not in ("SOURCE_VERIFIED", "IMPLEMENTATION_VERIFIED"):
        return False, f"deployment truth status is {status or 'missing'}"
    if not str(payload.get("address") or "").strip():
        return False, "deployment truth has no address"
    if payload.get("chain_id") is None:
        return False, "deployment truth has no chain id"
    if status == "IMPLEMENTATION_VERIFIED":
        if payload.get("implementation_source_status") != "verified":
            return False, "proxy implementation source is not verified"
        if payload.get("implementation_source_bound") is not True:
            return False, "proxy implementation source is not bound to its runtime"
        binding = payload.get("implementation_runtime_binding") or {}
    else:
        if payload.get("source_bound") is not True:
            return False, "verified source is not bound to the deployed runtime"
        binding = payload.get("runtime_binding") or {}
    if binding.get("status") not in BOUND_STATUSES:
        return False, (
            "runtime binding is "
            f"{binding.get('status') or 'missing'}; expected one of "
            + ", ".join(BOUND_STATUSES))
    # A record that carries an equivalence check must pass it. An equivalence
    # record is evidence, so a failure is a failure even when the raw bytes
    # matched: the dispatcher the source claims is not the one deployed.
    #
    # One case is a binding without being equivalence: the instruction streams
    # are identical and only the CBOR trailer (compiler version and source
    # hash) differs. That is what a real recompile of a real deployment looks
    # like, so it counts -- but only when the binding itself is tail-only and
    # the layout and AST comparisons do not contradict it. It is never reported
    # as EQUIVALENT.
    #
    # A tail-only match is byte identity of the code itself, so the dispatcher
    # is provably the one the source compiles to. The PUSH4 selector heuristic
    # under-recovers on a via-ir dispatcher (it also reads data constants as
    # selectors), so ``missing_in_deployment`` there is the heuristic's error,
    # not a selector the code fails to dispatch; it must not veto a byte match.
    equivalence = payload.get("equivalence")
    if isinstance(equivalence, dict) and equivalence:
        status = str(equivalence.get("status") or "")
        # Two statuses bind without being equivalence proofs, and both are byte
        # identity of the code itself: METADATA_ONLY (only the CBOR trailer
        # differs) and IMMUTABLES_MASKED (only the ranges solc fills from the
        # constructor differ, and the immutable values are deployment inputs).
        bound_without_equivalence = (
            status in ("METADATA_ONLY", "IMMUTABLES_MASKED")
            and str(binding.get("status") or "") == status
            and equivalence.get("layout_match") is not False
            and equivalence.get("ast_match") is not False
        )
        if equivalence.get("equivalent") is not True and not bound_without_equivalence:
            return False, (
                "source equivalence is "
                f"{status or 'missing'}: "
                f"{equivalence.get('detail') or 'no detail'}")
        if bound_without_equivalence:
            reason = ("only the metadata tail differs" if status == "METADATA_ONLY"
                      else "only the immutable values differ, and they are "
                           "deployment inputs")
            return True, ("verified source is bound to the deployed runtime; "
                          f"{reason}, which is a binding, not a byte-identical "
                          "equivalence proof")
    return True, "verified source is bound to the deployed runtime"
