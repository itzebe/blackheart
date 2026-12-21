"""One command joins deployment truth, verified source, component and record."""

from __future__ import annotations

import json
import shutil

import pytest

from blackheart.ingest.deployment import bind_deployment, write_binding
from blackheart.watch.source import SourceBundle

SOURCE = """pragma solidity ^0.8.20;

contract Vault {
    address public owner;

    constructor() { owner = msg.sender; }

    function setOwner(address next) external { owner = next; }
}
"""


class _Chain:
    def call(self, method: str, params: list) -> str:
        return {
            "eth_chainId": "0x1",
            "eth_blockNumber": "0x10",
            "eth_getCode": "0x6000",
            "eth_getStorageAt": "0x0",
        }[method]


class _Source:
    def __init__(self, files: dict[str, str] | None = None, status: str = "verified"):
        self.files = files if files is not None else {"src/Vault.sol": SOURCE}
        self.status = status

    def fetch(self, chain_id: int, address: str) -> SourceBundle:
        return SourceBundle(
            chain_id=chain_id, address=address, status=self.status,
            ok=self.status == "verified", files=self.files,
            compiler="0.8.20", compiler_version="0.8.20",
        )


def _bind(**overrides):
    kwargs = dict(
        repository="example/protocol", commit="a" * 40, rpc_url="http://fake",
        client=_Chain(), source_client=_Source(),
        recompile=lambda files, compiler: bytes.fromhex("6000"),
        smoke_test="passed",
        # The chain below is a fake, so the real recompiled-source equivalence
        # check cannot match it. Tests that exercise equivalence opt in.
        equivalence=False,
    )
    kwargs.update(overrides)
    return bind_deployment(
        "0x0000000000000000000000000000000000000001", 1, **kwargs)


def test_a_verified_deployment_emits_a_complete_record():
    binding = _bind()
    assert binding.bound, binding.reason
    assert binding.component == "Vault"
    assert binding.record["repository"] == "example/protocol"
    assert binding.record["commit"] == "a" * 40
    assert binding.record["smoke_test"] == "passed"
    assert binding.decision["admitted"] is True


def test_a_missing_commit_blocks_before_any_chain_call():
    binding = _bind(commit="")
    assert binding.status == "BLOCKED"
    assert "commit" in binding.missing


def test_a_source_that_is_not_runtime_bound_blocks():
    class Unbound(_Source):
        def fetch(self, chain_id: int, address: str) -> SourceBundle:
            bundle = super().fetch(chain_id, address)
            bundle.status = "unverified"
            bundle.ok = False
            return bundle

    binding = _bind(source_client=Unbound())
    assert binding.status == "BLOCKED"
    assert "source_bound" in binding.missing


def test_a_failed_smoke_test_blocks_the_record():
    binding = _bind(smoke_test="failed")
    assert binding.status == "BLOCKED"
    assert "smoke_test" in binding.missing
    assert "smoke test is failed" in binding.reason


def test_an_unknown_component_blocks():
    binding = _bind(component="Missing")
    assert binding.status == "BLOCKED"
    assert "component" in binding.missing


def test_write_binding_writes_a_loadable_record(tmp_path):
    binding = _bind()
    path = tmp_path / "binding.json"
    write_binding(binding, str(path))
    payload = json.loads(path.read_text())
    assert payload["bound"] is True
    record = json.loads(path.with_suffix(".record.json").read_text())
    assert record["target_component"] == "Vault"


@pytest.mark.skipif(shutil.which("forge") is None, reason="forge is not installed")
def test_automatic_smoke_test_compiles_the_verified_source():
    binding = _bind(smoke_test="auto")
    assert binding.bound, binding.reason
    assert binding.smoke_test == "passed"


def test_equivalence_evidence_is_recorded_and_a_mismatch_blocks(monkeypatch):
    import blackheart.ingest.deployment as deployment_mod
    from blackheart.ingest.equivalence import EquivalenceReport

    def equivalent(*args, **kwargs):
        return EquivalenceReport("EQUIVALENT", "selectors dispatched",
                                 binding={"status": "METADATA_ONLY", "bound": True},
                                 source_selectors=["deadbeef"],
                                 deployed_selectors=["deadbeef"])

    monkeypatch.setattr(deployment_mod, "check_equivalence", equivalent)
    binding = _bind(equivalence=True)
    assert binding.bound, binding.reason
    assert binding.equivalence["equivalent"] is True
    assert binding.equivalence["bytecode_match"] == "METADATA_ONLY"
    assert binding.truth["equivalence"]["status"] == "EQUIVALENT"
    from blackheart.ingest.truth import validate_deployment_truth
    ok, _ = validate_deployment_truth(binding.truth)
    assert ok

    def mismatch(*args, **kwargs):
        return EquivalenceReport("SELECTOR_MISMATCH", "1 source selector is not dispatched",
                                 binding={"status": "EXACT", "bound": True},
                                 source_selectors=["deadbeef"],
                                 deployed_selectors=[])

    monkeypatch.setattr(deployment_mod, "check_equivalence", mismatch)
    blocked = _bind(equivalence=True)
    assert blocked.status == "BLOCKED"
    assert "equivalence" in blocked.missing
    assert "not equivalent" in blocked.reason
    assert blocked.truth["equivalence"]["equivalent"] is False


def test_validate_deployment_truth_refuses_a_failed_equivalence_record():
    from blackheart.ingest.truth import validate_deployment_truth

    truth = {
        "status": "SOURCE_VERIFIED", "address": "0xabc", "chain_id": 1,
        "source_bound": True,
        "runtime_binding": {"status": "EXACT", "bound": True},
        "equivalence": {"status": "BYTECODE_MISMATCH", "equivalent": False,
                        "detail": "runtime differs"},
    }
    ok, reason = validate_deployment_truth(truth)
    assert not ok
    assert "equivalence" in reason

    truth["equivalence"] = {"status": "EQUIVALENT", "equivalent": True}
    ok, _ = validate_deployment_truth(truth)
    assert ok


def test_a_real_solc_recompile_records_equivalence():
    from blackheart.ingest.solc import compile_sources
    from blackheart.ingest.equivalence import check_equivalence

    outcome = compile_sources({"src/Vault.sol": SOURCE}, compiler="")
    if not outcome.ok:
        pytest.skip(f"no solc: {outcome.reason}")
    artifact = next(iter(outcome.artifacts.values()))
    runtime = bytes.fromhex(artifact.runtime_bytecode.removeprefix("0x"))
    report = check_equivalence({"src/Vault.sol": SOURCE}, runtime,
                               compiler=outcome.tool)
    assert report.equivalent, report.detail
    assert report.status == "EQUIVALENT"
    assert report.binding["status"] in ("EXACT", "METADATA_ONLY")


class _NoExplorer:
    """An explorer client that must never be called for a local-source bind."""

    def fetch(self, chain_id: int, address: str):  # pragma: no cover - asserted
        raise AssertionError("a local-source binding must not consult an explorer")


def test_a_local_source_tree_binds_without_an_explorer():
    binding = bind_deployment(
        "0x0000000000000000000000000000000000000001", 1,
        repository="local/tree", commit="b" * 40, rpc_url="http://fake",
        client=_Chain(), source_client=_NoExplorer(),
        local_source={"src/Vault.sol": SOURCE},
        recompile=lambda files, compiler: bytes.fromhex("6000"),
        smoke_test="passed", equivalence=False,
    )
    assert binding.bound, binding.reason
    assert binding.source_origin == "local-source"
    assert binding.truth["source_origin"] == "local-source"
    assert binding.truth["source_bound"] is True
    assert any("operator's local tree" in note for note in binding.truth["limitations"])
    assert binding.to_dict()["source_origin"] == "local-source"


def test_a_local_source_that_does_not_reproduce_the_runtime_blocks():
    binding = bind_deployment(
        "0x0000000000000000000000000000000000000001", 1,
        repository="local/tree", commit="b" * 40, rpc_url="http://fake",
        client=_Chain(), source_client=_NoExplorer(),
        local_source={"src/Vault.sol": SOURCE},
        recompile=lambda files, compiler: bytes.fromhex("6001"),
        smoke_test="passed", equivalence=False,
    )
    assert not binding.bound
    assert binding.truth.get("source_bound") is not True


def test_read_source_tree_skips_harness_trees(tmp_path):
    from blackheart.ingest.deployment import read_source_tree

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text(SOURCE, encoding="utf-8")
    (tmp_path / "test").mkdir()
    (tmp_path / "test" / "Vault.t.sol").write_text(SOURCE, encoding="utf-8")
    files = read_source_tree(tmp_path)
    assert "src/Vault.sol" in files
    assert "test/Vault.t.sol" not in files


def test_a_bind_searches_the_compiler_settings_when_the_deployment_has_none(monkeypatch):
    """A local source tree carries no build settings, and a real deployment was
    built with whatever its project configured. The bind searches a bounded
    settings space, records the combination that reproduced the runtime, and a
    mismatch names every combination tried.
    """
    import blackheart.ingest.solc as solc
    from blackheart.ingest.verified import bind_verified_source

    from blackheart.ingest.truth import local_attestation

    runtime = bytes.fromhex("6000")
    seen: list[dict] = []

    def fake_recompiler(deployed, *, optimizer=None, optimizer_runs=None,
                        evm_version="", **_kw):
        seen.append({"optimizer": optimizer, "optimizer_runs": optimizer_runs,
                     "evm_version": evm_version})

        def _compile(files, compiler):
            # Only the optimized 200-run build reproduces the runtime.
            return runtime if optimizer is True and optimizer_runs == 200 else bytes.fromhex("6001")
        return _compile

    monkeypatch.setattr(solc, "default_recompiler", fake_recompiler)
    att = local_attestation(1, "0x" + "0" * 40, {"src/Vault.sol": SOURCE})
    binding = bind_verified_source(att, runtime)
    assert binding.bound, binding.detail
    assert binding.settings == {"optimizer": True, "optimizer_runs": 200,
                                "evm_version": "default"}
    assert len(seen) >= 3
    assert binding.to_dict()["settings"]["optimizer_runs"] == 200


def test_a_bind_that_matches_no_settings_names_what_it_tried(monkeypatch):
    import blackheart.ingest.solc as solc
    from blackheart.ingest.verified import bind_verified_source
    from blackheart.ingest.truth import local_attestation

    def fake_recompiler(deployed, **_kw):
        return lambda files, compiler: bytes.fromhex("6001")

    monkeypatch.setattr(solc, "default_recompiler", fake_recompiler)
    att = local_attestation(1, "0x" + "0" * 40, {"src/Vault.sol": SOURCE})
    binding = bind_verified_source(att, bytes.fromhex("6000"))
    assert not binding.bound
    assert binding.status == "MISMATCH"
    assert "none reproduced the runtime" in binding.detail
    payload = binding.to_dict()
    assert payload["searched"] and all("evm_version" in s for s in payload["searched"])


def test_a_metadata_only_binding_binds_but_is_not_called_equivalent(monkeypatch):
    """B4: a real verified source recompiles with a different metadata tail.

    Every explorer-verified source recompiles from a scratch path, so the CBOR
    trailer differs while the code and every selector agree. That binds the source
    to the deployment -- what ``truth.source_bound`` records and what a finding
    needs -- but it is not a byte-identical proof. Refusing it blocked every real
    target (WETH included); calling it equivalent would be a lie. Both facts are
    recorded.
    """
    import blackheart.ingest.deployment as deployment_mod
    from blackheart.ingest.equivalence import EquivalenceReport
    from blackheart.ingest.truth import validate_deployment_truth

    tail = b"\xa2" + b"\x00" * 4
    tail += len(tail).to_bytes(2, "big")
    deployed = "0x6000" + tail.hex()

    class _TailedChain(_Chain):
        def call(self, method: str, params: list) -> str:
            if method == "eth_getCode":
                return deployed
            return super().call(method, params)

    def metadata_only(*args, **kwargs):
        return EquivalenceReport(
            "METADATA_ONLY",
            "code matches; only the metadata tail differs",
            binding={"status": "METADATA_ONLY", "bound": True},
            source_selectors=["deadbeef"], deployed_selectors=["deadbeef"],
            layout_match=True, ast_match=True)

    monkeypatch.setattr(deployment_mod, "check_equivalence", metadata_only)
    binding = _bind(client=_TailedChain(), equivalence=True)

    assert binding.bound, binding.reason
    assert binding.truth["runtime_binding"]["status"] == "METADATA_ONLY"
    assert binding.equivalence["status"] == "METADATA_ONLY"
    assert binding.equivalence["equivalent"] is False
    assert binding.truth["source_bound"] is True
    assert any("metadata-only binding" in text
               for text in binding.truth.get("limitations") or [])
    ok, reason = validate_deployment_truth(binding.truth)
    assert ok, reason
    assert binding.record["known_limitations"], "the caveat never reached the record"


def test_a_bytecode_mismatch_still_blocks_the_binding(monkeypatch):
    """The loosening stops at the code: a body that differs is never bound."""
    import blackheart.ingest.deployment as deployment_mod
    from blackheart.ingest.equivalence import EquivalenceReport

    def mismatch(*args, **kwargs):
        return EquivalenceReport(
            "BYTECODE_MISMATCH", "runtime bytecode differs before the metadata tail",
            binding={"status": "MISMATCH", "bound": False},
            source_selectors=["deadbeef"], deployed_selectors=[])

    monkeypatch.setattr(deployment_mod, "check_equivalence", mismatch)
    blocked = _bind(equivalence=True)
    assert blocked.status == "BLOCKED"
    assert "equivalence" in blocked.missing
    assert blocked.equivalence["status"] == "BYTECODE_MISMATCH"


def test_validate_accepts_a_metadata_only_binding_despite_the_selector_heuristic():
    """A tail-only match is byte identity of the code; a via-ir dispatcher makes
    the PUSH4 selector heuristic under-recover, and that must not veto the bind."""
    from blackheart.ingest.truth import validate_deployment_truth

    truth = {
        "status": "SOURCE_VERIFIED", "address": "0xabc", "chain_id": 1,
        "source_bound": True,
        "runtime_binding": {"status": "METADATA_ONLY", "bound": True},
        "equivalence": {
            "status": "METADATA_ONLY", "equivalent": False,
            "missing_in_deployment": ["deadbeef"],  # heuristic miss on via-ir
            "layout_match": None, "ast_match": None,
            "detail": "code matches; only the metadata tail differs",
        },
    }
    ok, why = validate_deployment_truth(truth)
    assert ok, why
    assert "metadata tail" in why


def test_validate_still_refuses_a_selector_mismatch_on_an_exact_binding():
    from blackheart.ingest.truth import validate_deployment_truth

    truth = {
        "status": "SOURCE_VERIFIED", "address": "0xabc", "chain_id": 1,
        "source_bound": True,
        "runtime_binding": {"status": "EXACT", "bound": True},
        "equivalence": {"status": "SELECTOR_MISMATCH", "equivalent": False,
                        "missing_in_deployment": ["deadbeef"],
                        "detail": "1 source selector is not dispatched"},
    }
    ok, why = validate_deployment_truth(truth)
    assert not ok and "equivalence" in why


def test_effective_compile_settings_fills_from_the_bundle():
    from types import SimpleNamespace
    from blackheart.ingest.truth import _effective_compile_settings

    bundle = SimpleNamespace(
        optimizer=True, optimizer_runs=1000000, via_ir=True, evm_version="london",
        bytecode_hash="none", remappings=(":solmate/=lib/solmate/",))
    att = SimpleNamespace(bundle=bundle)
    settings, remaps = _effective_compile_settings(att, None, ())
    assert settings["via_ir"] is True
    assert settings["bytecode_hash"] == "none"
    assert settings["optimizer_runs"] == 1000000
    assert remaps == (":solmate/=lib/solmate/",)
    # The caller's own project setting wins over the bundle's.
    settings2, _ = _effective_compile_settings(att, {"via_ir": False}, ())
    assert settings2["via_ir"] is False


def test_materialise_bundle_writes_a_project_with_normalised_remappings():
    from blackheart.ingest.truth import _materialise_bundle

    files = {"src/A.sol": "contract A {}",
             "lib/solmate/src/tokens/ERC20.sol": "// solmate"}
    root, remaps = _materialise_bundle(files, (":solmate/=lib/solmate/",))
    try:
        assert (root / "src" / "A.sol").read_text() == "contract A {}"
        assert (root / "lib" / "solmate" / "src" / "tokens" / "ERC20.sol").read_text() == "// solmate"
        toml = (root / "foundry.toml").read_text()
        assert 'src = "src"' in toml
        assert "solmate/=lib/solmate/" in toml
        assert remaps == ("solmate/=lib/solmate/",)
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_infer_compile_settings_finds_via_ir_and_bytecode_hash_none():
    from blackheart.ingest.truth import infer_compile_settings

    # The deployment was built with via_ir=True, bytecode_hash="none",
    # optimizer=True@1_000_000 -- and the verified bundle recorded NONE of it.
    tried: list[dict] = []

    def probe(cand):
        tried.append(dict(cand))
        exact = (cand.get("via_ir") is True
                 and cand.get("bytecode_hash") == "none"
                 and cand.get("optimizer") is True
                 and cand.get("optimizer_runs") == 1_000_000)
        return object() if exact else None

    won, result = infer_compile_settings({}, probe)
    assert won is not None and result is not None
    assert won["via_ir"] is True and won["bytecode_hash"] == "none"
    assert won["optimizer_runs"] == 1_000_000
    assert len(tried) == 1  # the Permit2-like candidate is tried first


def test_infer_compile_settings_bounds_attempts_and_keeps_a_pinned_setting():
    from blackheart.ingest.truth import infer_compile_settings

    tried: list[dict] = []

    def never(cand):
        tried.append(dict(cand))
        return None

    # Nothing matches: the search is bounded and returns None (honest degrade).
    won, result = infer_compile_settings({}, never, max_attempts=4)
    assert won is None and result is None and len(tried) == 4
    # A pinned optimizer is never varied.
    tried.clear()
    infer_compile_settings({"optimizer": False}, never, max_attempts=8)
    assert tried and all(c["optimizer"] is False for c in tried)


IMPL = "0x00000000000000000000000000000000000000aa"


class _ProxyChain:
    """A minimal EIP-1967 proxy: a short forwarder whose slot names IMPL."""

    def __init__(self, impl_code: str = "0x6000", proxy_code: str = "0x6000"):
        self.impl_code = impl_code
        self.proxy_code = proxy_code

    def call(self, method: str, params: list) -> str:
        if method == "eth_chainId":
            return "0x1"
        if method == "eth_blockNumber":
            return "0x10"
        if method == "eth_getCode":
            return self.impl_code if params[0].lower() == IMPL else self.proxy_code
        if method == "eth_getStorageAt":
            slot = str(params[1]).lower()
            if slot.startswith("0x360894"):
                return "0x" + "00" * 12 + IMPL[2:]
            return "0x" + "00" * 32
        raise AssertionError(method)


def test_a_local_source_is_compared_with_the_implementation_not_the_proxy():
    """A proxy is a 76-byte forwarder; the operator's tree is the implementation.

    Comparing the tree with the proxy shell made every real proxy deployment
    "mismatch" its own source, so a binding was unreachable on a live program.
    """
    chain = _ProxyChain(impl_code="0x6000", proxy_code="0x363d3d373d3d3d363d73")
    binding = bind_deployment(
        "0x0000000000000000000000000000000000000001", 1,
        repository="local/tree", commit="b" * 40, rpc_url="http://fake",
        client=chain, source_client=_NoExplorer(),
        component="Vault",
        local_source={"src/Vault.sol": SOURCE},
        recompile=lambda files, compiler: bytes.fromhex("6000"),
        smoke_test="passed", equivalence=False,
    )
    assert binding.bound, binding.reason
    assert binding.truth["implementation"] == IMPL
    assert binding.truth["source_bound"] is True
    assert binding.truth["runtime_binding"]["status"] in {"EXACT", "METADATA_ONLY"}


def test_a_local_source_that_matches_only_the_proxy_still_blocks():
    """The proxy's own bytes are not the tree's runtime: a match on them is not a bind."""
    chain = _ProxyChain(impl_code="0x6001", proxy_code="0x6000")
    binding = bind_deployment(
        "0x0000000000000000000000000000000000000001", 1,
        repository="local/tree", commit="b" * 40, rpc_url="http://fake",
        client=chain, source_client=_NoExplorer(),
        component="Vault",
        local_source={"src/Vault.sol": SOURCE},
        recompile=lambda files, compiler: bytes.fromhex("6000"),
        smoke_test="passed", equivalence=False,
    )
    assert not binding.bound
    assert binding.truth.get("source_bound") is not True


def test_a_named_compiler_version_resolves_to_a_verified_binary(tmp_path, monkeypatch):
    """`--compiler 0.8.26` must reach the recompile, not be silently ignored.

    A deployment is built with the compiler its authors pinned; recompiling it
    with a newer one changes the runtime, so the version has to travel.
    """
    from blackheart import cli

    installed = tmp_path / "solc-0.8.26"
    installed.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    monkeypatch.setattr("blackheart.ingest.solc._versioned_solc",
                        lambda version="": str(installed))
    assert cli._resolve_named_compiler("0.8.26") == str(installed)

    local = tmp_path / "my-solc"
    local.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    assert cli._resolve_named_compiler(str(local)) == str(local)
    assert cli._resolve_named_compiler("") == ""

    with pytest.raises(SystemExit):
        cli._resolve_named_compiler(str(tmp_path / "missing-solc"))


def test_a_missing_compiler_version_fails_closed(monkeypatch):
    from blackheart import cli

    monkeypatch.setattr("blackheart.ingest.solc._versioned_solc", lambda version="": None)
    monkeypatch.setattr("blackheart.toolchain.solc_install.install_policy", lambda: False)
    with pytest.raises(SystemExit) as excinfo:
        cli._resolve_named_compiler("0.8.19")
    assert "NO_COMPILER" in str(excinfo.value)
