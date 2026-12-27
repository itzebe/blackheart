"""B4: an address target is confirmed only by a runtime-bound truth record.

`deployment bind` is the automated path -- fetch the runtime, recompile the
verified source, compare the two -- and the truth record it writes is what the
findings gate reads. Metadata alone (a verified source with no runtime
comparison) is not equivalence, so it can never reach CONFIRMED.

These tests pin the finding layer: the same record, with and without a bound
runtime, must land on opposite sides of the gate.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.findings import FindingRecord
from blackheart.liveness import classify_deployment_truth
from blackheart.toolchain.enforce import self_test_record  # noqa: F401  (suite gate)

ADDRESS = "0x00000000000000000000000000000000000000a1"

#: A record that proves the deployed runtime is the verified source.
BOUND_TRUTH = {
    "status": "SOURCE_VERIFIED",
    "address": ADDRESS,
    "chain_id": 1,
    "source_status": "verified",
    "source_bound": True,
    "runtime_binding": {"status": "EXACT", "bound": True},
    "equivalence": {"status": "EQUIVALENT", "equivalent": True},
}

#: Verified source, but nothing compared it with the deployed runtime.
METADATA_ONLY_TRUTH = {
    "status": "SOURCE_VERIFIED",
    "address": ADDRESS,
    "chain_id": 1,
    "source_status": "verified",
    "source_bound": False,
    "runtime_binding": {"status": "RECOMPILE_FAILED", "bound": False,
                        "reason": "the compiler produced no artifacts"},
}

STALE_TRUTH = {
    "status": "SOURCE_VERIFIED",
    "address": ADDRESS,
    "chain_id": 1,
    "source_status": "verified",
    "source_bound": True,
    "runtime_binding": {"status": "EXACT", "bound": True},
    "equivalence": {"status": "BYTECODE_MISMATCH", "equivalent": False},
}


def _record(**overrides) -> FindingRecord:
    fields = dict(
        finding_id="pipeline-1-0x00000000000000000000000000000000000000a1",
        title="A re-entrant withdrawal pays twice",
        target=ADDRESS,
        component="Vault",
        severity="high",
        evidence_ids=["ev-1"],
        verification_result="INDEPENDENTLY_VERIFIED",
        reviewer="an independent reviewer",
        review_independence="INDEPENDENT_MODEL",
        authorizations=["scope: example/protocol programme, target Vault"],
        deployment_truth=dict(BOUND_TRUTH),
        deployment_truth_required=True,
    )
    fields.update(overrides)
    return FindingRecord(**fields)


def test_a_bound_runtime_is_live_and_confirmable():
    record = _record()
    assert record.effective_deployment_status() == "LIVE"
    assert record.missing_confirmation_fields() == []
    assert record.confirm() is True
    assert record.is_confirmed()


def test_metadata_only_is_not_equivalence():
    status, reason = classify_deployment_truth(METADATA_ONLY_TRUTH)
    assert status == "STALE_SOURCE"
    assert "bound" in reason or "RECOMPILE_FAILED" in reason

    record = _record(deployment_truth=dict(METADATA_ONLY_TRUTH))
    assert record.confirm() is False, "an unbound source is not a live deployment"
    assert not record.is_confirmed()
    missing = " ".join(record.missing_confirmation_fields())
    assert "live deployment" in missing


def test_a_stale_or_divergent_build_is_not_confirmable():
    record = _record(deployment_truth=dict(STALE_TRUTH))
    assert record.effective_deployment_status() == "STALE_SOURCE"
    assert record.confirm() is False


def test_an_unreadable_chain_is_unknown_and_not_confirmable():
    record = _record(deployment_truth={})
    assert record.effective_deployment_status() == "UNKNOWN"
    assert record.confirm() is False


def test_declaring_live_cannot_override_an_unbound_truth():
    record = _record(deployment_truth=dict(METADATA_ONLY_TRUTH),
                     deployment_status="LIVE")
    status, reason = record.deployment_liveness()
    assert status == "LIVE"
    assert "deployment truth is STALE_SOURCE" in reason
    assert record.confirm() is False


def test_an_address_target_with_no_truth_at_all_is_refused():
    record = _record(deployment_truth={}, deployment_truth_required=False)
    # The address in ``target`` is enough to require a live-deployment claim.
    assert record.requires_deployment_truth() is True
    assert record.confirm() is False


def test_a_source_only_target_is_not_address_gated_but_needs_its_policy():
    record = _record(target="Ledger.sol", component="Ledger",
                     deployment_truth={}, deployment_truth_required=False,
                     deployment_status="SOURCE_ONLY")
    assert record.requires_deployment_truth() is False
    assert record.confirm() is False, "undeployed source needs an explicit policy"
    record.source_only_authorized = True
    record.source_only_policy = "the program covers undeployed source"
    assert record.confirm() is True


# --------------------------------------------------------------------------- #
# The binding is the default path from a source witness
# --------------------------------------------------------------------------- #
CLAIMS = """
pragma solidity ^0.8.0;
contract ClaimsV {
    struct Claim { uint256 owed; }
    mapping(address => Claim) public claims;
    function fund() external payable { claims[msg.sender].owed += msg.value; }
    function withdraw() external {
        uint256 a = claims[msg.sender].owed;
        payable(msg.sender).transfer(a);
    }
}
"""


def _runtime_of(source: str, name: str = "ClaimsV.sol"):
    from blackheart.ingest.solc import compile_sources

    outcome = compile_sources({name: source})
    if not outcome.ok:
        pytest.skip(f"no solc: {outcome.reason}")
    artifact = next(iter(outcome.artifacts.values()))
    return bytes.fromhex(artifact.runtime_bytecode.removeprefix("0x"))


def test_a_source_run_that_names_an_address_binds_it_by_default(tmp_path):
    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    path = tmp_path / "ClaimsV.sol"
    path.write_text(CLAIMS, encoding="utf-8")
    runtime = _runtime_of(CLAIMS)

    bound = run_source_pipeline(PipelineConfig(
        source_path=str(path), contract_name="ClaimsV", max_depth=2,
        address=ADDRESS, chain_id=1, runtime_code=runtime,
        write_finding=False, evidence_root=str(tmp_path / "ev")))
    truth = bound.deployment
    assert truth["source_bound"] is True
    assert truth["runtime_binding"]["status"] in ("EXACT", "METADATA_ONLY")
    assert classify_deployment_truth(truth)[0] == "LIVE"

    # A runtime the source does not reproduce is a named failure, not a bind.
    unbound = run_source_pipeline(PipelineConfig(
        source_path=str(path), contract_name="ClaimsV", max_depth=2,
        address=ADDRESS, chain_id=1, runtime_code=b"\x60\x00",
        write_finding=False, evidence_root=str(tmp_path / "ev2")))
    truth = unbound.deployment
    assert truth["source_bound"] is False
    assert truth["runtime_binding"]["status"] == "MISMATCH"
    assert classify_deployment_truth(truth)[0] == "STALE_SOURCE"


def test_a_source_run_without_an_address_claims_no_deployment(tmp_path):
    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    path = tmp_path / "ClaimsV.sol"
    path.write_text(CLAIMS, encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path), contract_name="ClaimsV", max_depth=2,
        write_finding=False, evidence_root=str(tmp_path / "ev")))
    assert result.deployment == {}


# --------------------------------------------------------------------------- #
# The bind path itself: a real tree, a real compiler, real evidence.
# --------------------------------------------------------------------------- #

FIXTURE = Path(__file__).parent / "fixtures" / "solvency"


def _solc_present() -> bool:
    from blackheart.engines.solidity.base import resolve_tool

    return resolve_tool("solc") is not None


def _compiled_runtime() -> tuple[dict[str, str], bytes]:
    from blackheart.ingest.compile import compile_project

    outcome = compile_project(FIXTURE, compatibility=self_test_record(),
                              target_component="*", repository="blackheart")
    assert outcome.status == "OK", outcome.reason
    raw = outcome.artifacts["VulnerableBank"].runtime_bytecode
    runtime = bytes.fromhex(raw[2:] if raw.startswith(("0x", "0X")) else raw)
    files = {path.name: path.read_text(encoding="utf-8")
             for path in sorted(FIXTURE.glob("*.sol"))}
    return files, runtime


def _retag_metadata(code: bytes) -> bytes:
    """Change only the CBOR trailer, so the code matches and the metadata does not."""
    length = int.from_bytes(code[-2:], "big")
    start = len(code) - 2 - length
    assert code[start] in (0xA1, 0xA2, 0xA3, 0xA4), "no solc metadata tail"
    mutated = bytearray(code)
    mutated[start] ^= 0x01
    return bytes(mutated)


@pytest.mark.skipif(not _solc_present(), reason="no solc on this host")
def test_a_local_tree_binds_and_is_equivalent_end_to_end():
    """B4: the bind path produces both the binding and the equivalence evidence."""
    from blackheart.ingest.truth import truth_from_local_source, validate_deployment_truth

    files, runtime = _compiled_runtime()
    truth = truth_from_local_source(ADDRESS, 1, files, runtime)
    payload = truth.to_dict()
    assert payload["source_bound"] is True
    # The two compiles differ only in the source paths recorded in the CBOR
    # trailer, so the honest status is a tail-only binding -- which is what a
    # real recompile of a real deployment always looks like.
    assert payload["runtime_binding"]["status"] in ("EXACT", "METADATA_ONLY")
    assert payload["equivalence"]["status"] in ("EQUIVALENT", "METADATA_ONLY")
    assert payload["equivalence"]["source_selectors"], "no selector evidence"
    ok, why = validate_deployment_truth(payload)
    assert ok is True, why
    assert _record(deployment_truth=payload).confirm() is True


@pytest.mark.skipif(not _solc_present(), reason="no solc on this host")
def test_a_metadata_only_match_is_bound_but_not_equivalent():
    """The code is the code, but a trailer difference is not an equivalence proof."""
    from blackheart.ingest.truth import truth_from_local_source, validate_deployment_truth

    files, runtime = _compiled_runtime()
    truth = truth_from_local_source(ADDRESS, 1, files, _retag_metadata(runtime))
    payload = truth.to_dict()
    assert payload["source_bound"] is True, "the stripped runtimes are identical"
    assert payload["runtime_binding"]["status"] == "METADATA_ONLY"
    assert payload["equivalence"]["status"] == "METADATA_ONLY"
    assert payload["equivalent"] is False, "a tail-only match is not equivalence"
    # ... but it is a real binding, so the gate admits it and says why.
    ok, why = validate_deployment_truth(payload)
    assert ok is True, why
    assert "metadata tail" in why
    assert _record(deployment_truth=payload).confirm() is True


@pytest.mark.skipif(not _solc_present(), reason="no solc on this host")
def test_a_source_that_does_not_match_the_runtime_is_not_bound():
    """A different contract's runtime is a mismatch, never a binding."""
    from blackheart.ingest.truth import truth_from_local_source, validate_deployment_truth

    files, runtime = _compiled_runtime()
    truth = truth_from_local_source(ADDRESS, 1, files, runtime[:-8] + b"\xff" * 8)
    payload = truth.to_dict()
    assert payload["source_bound"] is False
    assert payload["equivalence"]["status"] == "BYTECODE_MISMATCH"
    assert validate_deployment_truth(payload)[0] is False


# --------------------------------------------------------------------------- #
# One compile, one compiler, one set of settings.
# --------------------------------------------------------------------------- #
OPTIMISED = """
pragma solidity ^0.8.0;
contract Optimised {
    function twice(uint256 x) external pure returns (uint256) { return x * 2; }
    function four(uint256 x) external pure returns (uint256) { return x * 4; }
}
"""


@pytest.mark.skipif(not _solc_present(), reason="no solc on this host")
def test_the_recompile_uses_the_project_s_own_compile_settings(tmp_path):
    """A project that enables the optimizer must reproduce its own deployment.

    The runtime here is what that project's settings produce. A recompile with
    solc's defaults produces different bytecode, so a bind that ignores the
    declared settings reports ``MISMATCH`` on a source that is *identical* --
    the exact artefact that made the deployment tests fail on a host whose
    Foundry defaults differ from solc's.
    """
    from blackheart.ingest.solc import compile_sources
    from blackheart.ingest.truth import truth_from_local_source

    (tmp_path / "foundry.toml").write_text(
        "[profile.default]\noptimizer = true\noptimizer_runs = 200\n",
        encoding="utf-8")
    source = tmp_path / "Optimised.sol"
    source.write_text(OPTIMISED, encoding="utf-8")

    outcome = compile_sources({"Optimised.sol": OPTIMISED}, optimizer=True,
                              optimizer_runs=200)
    assert outcome.status == "OK", outcome.reason
    runtime = bytes.fromhex(
        next(iter(outcome.artifacts.values())).runtime_bytecode.removeprefix("0x"))

    files = {"Optimised.sol": OPTIMISED}
    bound = truth_from_local_source(ADDRESS, 1, files, runtime,
                                    project_root=tmp_path)
    payload = bound.to_dict()
    assert payload["compile_settings"]["optimizer"] is True
    assert payload["source_bound"] is True, payload["runtime_binding"]
    assert payload["runtime_binding"]["status"] in ("EXACT", "METADATA_ONLY")

    # The same bind without a project root has no *declared* settings, so the
    # bind infers them (a bounded matrix over optimizer/runs/via_ir/metadata)
    # and -- this is the part the evidence needs -- records the set it used, so
    # a reviewer can re-run the compile rather than guess how it was made.
    unset = truth_from_local_source(ADDRESS, 1, files, runtime).to_dict()
    assert unset["source_bound"] is True
    assert unset["runtime_binding"]["status"] in ("EXACT", "METADATA_ONLY")
    assert unset["compile_settings"].get("optimizer") is True
    assert unset["compile_settings"].get("optimizer_runs") == 200


@pytest.mark.skipif(not _solc_present(), reason="no solc on this host")
def test_the_source_pipeline_binds_with_the_tree_s_compile_settings(tmp_path):
    """The wiring: the pipeline hands the tree's own settings to the bind.

    The unit above proves the bind honours settings it is given. This proves the
    pipeline *gives* them -- a source run against a named address recompiles the
    tree the way the tree says to compile, so a Foundry project that enables the
    optimizer binds instead of reporting a spurious ``STALE_SOURCE``.
    """
    from blackheart.ingest.solc import compile_sources
    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    (tmp_path / "foundry.toml").write_text(
        "[profile.default]\noptimizer = true\noptimizer_runs = 200\n",
        encoding="utf-8")
    (tmp_path / "Optimised.sol").write_text(OPTIMISED, encoding="utf-8")
    outcome = compile_sources({"Optimised.sol": OPTIMISED}, optimizer=True,
                              optimizer_runs=200)
    assert outcome.status == "OK", outcome.reason
    runtime = bytes.fromhex(
        next(iter(outcome.artifacts.values())).runtime_bytecode.removeprefix("0x"))

    result = run_source_pipeline(PipelineConfig(
        source_path=str(tmp_path / "Optimised.sol"), contract_name="Optimised",
        max_depth=2, address=ADDRESS, chain_id=1, runtime_code=runtime,
        write_finding=False, evidence_root=str(tmp_path / "ev")))
    truth = result.deployment
    assert truth["source_bound"] is True, truth.get("runtime_binding")
    assert truth["compile_settings"]["optimizer"] is True
    assert truth["runtime_binding"]["status"] in ("EXACT", "METADATA_ONLY")
