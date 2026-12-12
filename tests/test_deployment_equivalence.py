"""B4: an address target is confirmed only by a runtime-bound truth record.

`deployment bind` is the automated path -- fetch the runtime, recompile the
verified source, compare the two -- and the truth record it writes is what the
findings gate reads. Metadata alone (a verified source with no runtime
comparison) is not equivalence, so it can never reach CONFIRMED.

These tests pin the finding layer: the same record, with and without a bound
runtime, must land on opposite sides of the gate.
"""

from __future__ import annotations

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
