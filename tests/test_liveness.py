"""Universal deployment-liveness gate: a source-only witness is never LIVE.

A finding must prove that the code it describes is actually deployed, that a
verified source exists for that address, and that the source recompiles to the
deployed runtime before it can be confirmed or rendered as a submission.
"""

from __future__ import annotations

import pytest

from blackheart.findings import FindingRecord
from blackheart.liveness import (
    DeploymentLiveness,
    LivenessResult,
    check_deployment_liveness,
    classify_deployment_truth,
)


def _truth(**over) -> dict:
    truth = {
        "status": "SOURCE_VERIFIED", "address": "0x" + "1" * 40, "chain_id": 1,
        "source_status": "verified", "source_bound": True,
        "runtime_binding": {"status": "EXACT", "bound": True},
    }
    truth.update(over)
    return truth


def test_no_truth_is_unknown():
    assert classify_deployment_truth({})[0] == DeploymentLiveness.UNKNOWN.value


def test_bytecode_only_is_not_deployed():
    status, reason = classify_deployment_truth(_truth(status="BYTECODE_ONLY"))
    assert status == DeploymentLiveness.NOT_DEPLOYED.value
    assert "not verified" in reason


def test_an_unreadable_deployment_is_unknown_not_absent():
    """An unreachable chain says nothing about the address."""
    status, reason = classify_deployment_truth(_truth(status="UNAVAILABLE"))
    assert status == DeploymentLiveness.UNKNOWN.value
    assert "nothing is claimed" in reason


def test_an_unverified_read_is_unknown():
    status, _ = classify_deployment_truth(_truth(status="UNVERIFIED"))
    assert status == DeploymentLiveness.UNKNOWN.value


def test_verified_but_unbound_is_stale_source():
    status, _ = classify_deployment_truth(_truth(source_bound=False))
    assert status == DeploymentLiveness.STALE_SOURCE.value


def test_bound_source_is_live():
    status, reason = classify_deployment_truth(_truth())
    assert status == DeploymentLiveness.LIVE.value
    assert "bound" in reason


def test_a_source_only_finding_is_refused_and_a_live_one_is_accepted():
    base = dict(finding_id="F-1", title="t", target="vault",
                evidence_ids=["e"], verification_result="reproduced",
                reviewer="independent-verifier")
    source_only = FindingRecord(**base)
    assert source_only.effective_deployment_status() == DeploymentLiveness.UNKNOWN.value
    assert source_only.confirm() is False
    assert any("live deployment" in item
               for item in source_only.missing_confirmation_fields())

    live = FindingRecord(**base, deployment_truth=_truth())
    assert live.effective_deployment_status() == DeploymentLiveness.LIVE.value
    assert live.confirm() is True


def test_an_explicit_policy_exception_allows_source_only():
    base = dict(finding_id="F-2", title="t", target="vault",
                evidence_ids=["e"], verification_result="reproduced",
                reviewer="independent-verifier", deployment_status="SOURCE_ONLY")
    refused = FindingRecord(**base)
    assert refused.confirm() is False
    allowed = FindingRecord(**base, source_only_authorized=True,
                            source_only_policy="program covers undeployed source")
    assert allowed.confirm() is True


def test_engage_report_refuses_a_non_live_finding(tmp_path):
    from blackheart.engage import render_report

    # A confirmed, evidence-gated record with no live deployment: the verdict
    # gate passes, so the refusal must be liveness, not the verdict.
    record = FindingRecord(finding_id="F-3", title="t", target="vault",
                           status="CONFIRMED", evidence_ids=["e"],
                           verification_result="reproduced",
                           reviewer="independent-verifier")
    assert record.missing_confirmation_fields() == [
        "live deployment (UNKNOWN: no deployment truth record)"]
    with pytest.raises(PermissionError, match="source-only"):
        render_report(record, tmp_path, force=True)


def test_check_deployment_liveness_classifies(monkeypatch):
    import blackheart.ingest.truth as truth_mod
    from blackheart.ingest.truth import DeploymentTruth

    monkeypatch.setattr(
        truth_mod, "deployment_truth",
        lambda *a, **k: DeploymentTruth(
            "SOURCE_VERIFIED", "0x" + "1" * 40, 1, source_bound=True,
            runtime_binding={"status": "EXACT"}))
    result = check_deployment_liveness("0x" + "1" * 40, "http://fake", client=object())
    assert result.status == DeploymentLiveness.LIVE.value
    assert result.live


def test_deployment_check_cli_is_read_only(monkeypatch, capsys):
    from blackheart import cli

    monkeypatch.setattr(
        "blackheart.liveness.check_deployment_liveness",
        lambda *a, **k: LivenessResult(
            DeploymentLiveness.LIVE.value,
            "verified source is bound to the deployed runtime", _truth()))
    code = cli.main(["deployment", "check", "--address", "0x" + "1" * 40,
                     "--chain", "1", "--json"])
    assert code == 0
    assert '"status": "LIVE"' in capsys.readouterr().out
