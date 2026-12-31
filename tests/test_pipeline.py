"""Close-the-loop pipeline: verified source -> price -> verify -> finding."""

from __future__ import annotations

from pathlib import Path

from blackheart.findings import FindingRepository
from blackheart.pipeline import PipelineConfig, run_pipeline
from blackheart.toolchain.enforce import (
    ExecutionTarget,
    authorized_execution,
    self_test_record,
)
from blackheart.watch.source import SourceBundle

VULNERABLE = """
contract Vault {
    mapping(address => uint) balance;
    uint totalSupply;
    function mint(uint amount) external { balance[msg.sender] += amount; }
}
"""

CLEAN = """
contract Vault {
    mapping(address => uint) balance;
    uint totalSupply;
    function deposit(uint amount) external { balance[msg.sender] += amount; totalSupply += amount; }
}
"""

ADDRESS = "0xAbCdEf01234567890123456789012345678901234"
CONTROL = "0x9999999999999999999999999999999999999999"


class FakeClient:
    def __init__(self, bundles):
        self.bundles = bundles

    def fetch(self, chain_id, address):
        bundle = self.bundles.get(address.lower())
        if bundle is not None:
            return bundle
        return SourceBundle(chain_id=chain_id, address=address.lower(),
                            status="not_verified", ok=False, error="not found")


def _bundle(address, source):
    return SourceBundle(
        chain_id=1, address=address.lower(), status="verified", ok=True,
        files={"Vault.sol": source}, compiler="solc",
        compiler_version="0.8.20",
    )


def _run(tmp_path: Path, *, control: bool = True, clean: bool = False,
         in_scope: bool = True, authorized: bool = True, repository: str = "blackheart",
         compatibility=None, mutation_audit: bool = False,
         bind_runtime: bool = True):
    client = FakeClient({
        ADDRESS.lower(): _bundle(ADDRESS, CLEAN if clean else VULNERABLE),
        CONTROL.lower(): _bundle(CONTROL, CLEAN),
    })
    config = PipelineConfig(
        chain_id=1, address=ADDRESS,
        control_address=CONTROL if control else "",
        repository=repository,
        findings_root=str(tmp_path / "findings"),
        evidence_root=str(tmp_path / "evidence"),
        reports_root=str(tmp_path / "reports"),
        client=client,
        in_scope=True if in_scope else None,
        authorization_gate_passed=True if authorized else None,
        compatibility=compatibility,
        run_mutation_audit=mutation_audit,
        runtime_code=b"\x60\x00" if bind_runtime else None,
        recompile=(lambda files, compiler: b"\x60\x00") if bind_runtime else None,
    )
    with authorized_execution(self_test_record(),
                              ExecutionTarget(name="ingest:Vault", repository="blackheart"),
                              "test"):
        return run_pipeline(config)


def test_verified_source_with_a_guarded_control_confirms_a_finding(tmp_path):
    result = _run(tmp_path)
    assert result.status == "VERIFIED"
    assert result.confirmed
    assert result.finding_status == "CONFIRMED"
    assert result.invariant_id.startswith("conservation:")
    assert result.economic["financial_impact_established"]
    assert result.economic["value_created"] > 0
    repo = FindingRepository(tmp_path / "findings")
    record = repo.get(result.finding_id)
    assert record is not None and record.status == "CONFIRMED"
    assert record.evidence_ids
    assert record.verification_result


def test_without_a_control_the_finding_stays_strongly_supported(tmp_path):
    result = _run(tmp_path, control=False)
    assert result.status == "REPRODUCED"
    assert not result.confirmed
    assert result.finding_status == "STRONGLY_SUPPORTED"
    assert "not confirmed" in result.verdict_line().lower()


def test_a_reproduced_verdict_names_the_check_that_failed(tmp_path):
    """An operator who passed scope must not be told scope is missing."""
    result = _run(tmp_path, control=False)
    line = result.verdict_line()
    assert "control_integrity" in line
    assert "scope_and_authorization" not in line


def test_without_a_runtime_binding_the_finding_is_not_confirmed(tmp_path):
    result = _run(tmp_path, bind_runtime=False)
    assert result.status == "VERIFIED"
    assert not result.confirmed
    assert result.finding_status == "STRONGLY_SUPPORTED"
    record = FindingRepository(tmp_path / "findings").get(result.finding_id)
    assert record is not None
    assert record.deployment_truth["source_bound"] is False
    assert any("deployment truth" in item for item in record.missing_confirmation_fields())


def test_a_clean_target_is_a_bounded_negative_with_no_finding(tmp_path):
    result = _run(tmp_path, clean=True)
    assert result.status == "NO_VIOLATION"
    assert result.finding_id == ""
    assert "bounded" in result.verdict_line().lower()
    assert not (tmp_path / "findings").exists()


def test_a_control_that_also_violates_rejects_the_finding(tmp_path):
    client = FakeClient({
        ADDRESS.lower(): _bundle(ADDRESS, VULNERABLE),
        CONTROL.lower(): _bundle(CONTROL, VULNERABLE),
    })
    config = PipelineConfig(
        chain_id=1, address=ADDRESS, control_address=CONTROL,
        repository="blackheart",
        findings_root=str(tmp_path / "findings"),
        evidence_root=str(tmp_path / "evidence"),
        reports_root=str(tmp_path / "reports"),
        client=client, in_scope=True, authorization_gate_passed=True,
    )
    with authorized_execution(self_test_record(),
                              ExecutionTarget(name="ingest:Vault", repository="blackheart"),
                              "test"):
        result = run_pipeline(config)
    assert result.status == "CERTIFIED_LEAD"
    assert result.finding_id == ""
    assert result.verification["disposition"] == "REJECTED"


def test_a_renamed_deployed_control_still_discriminates(tmp_path):
    """`--control-address` at a differently-named implementation is a real control.

    The deployed path synthesises one contract per address and its invariant ids
    carry no contract prefix, so the twin's own name is irrelevant: the same
    sequence replays on the patched body and the same invariant is compared. That
    is the opposite of the composed source path, where the namespace made a
    renamed twin non-discriminating -- this test pins the deployed behaviour so a
    future change cannot assume both paths read the same.
    """
    client = FakeClient({
        ADDRESS.lower(): _bundle(ADDRESS, VULNERABLE),
        CONTROL.lower(): SourceBundle(
            chain_id=1, address=CONTROL.lower(), status="verified", ok=True,
            files={"SafeVault.sol": CLEAN.replace("contract Vault", "contract SafeVault")},
            compiler="solc", compiler_version="0.8.20"),
    })
    config = PipelineConfig(
        chain_id=1, address=ADDRESS, control_address=CONTROL,
        repository="blackheart",
        findings_root=str(tmp_path / "findings"),
        evidence_root=str(tmp_path / "evidence"),
        reports_root=str(tmp_path / "reports"),
        client=client, in_scope=True, authorization_gate_passed=True,
        runtime_code=b"\x60\x00", recompile=(lambda files, compiler: b"\x60\x00"),
    )
    with authorized_execution(self_test_record(),
                              ExecutionTarget(name="ingest:Vault", repository="blackheart"),
                              "test"):
        result = run_pipeline(config)
    assert result.status == "VERIFIED"
    assert result.verification["checks"]["control_integrity"]["passed"] is True


def test_a_renamed_deployed_control_that_also_violates_rejects(tmp_path):
    """The renamed case must still fail closed when the twin shares the flaw."""
    client = FakeClient({
        ADDRESS.lower(): _bundle(ADDRESS, VULNERABLE),
        CONTROL.lower(): SourceBundle(
            chain_id=1, address=CONTROL.lower(), status="verified", ok=True,
            files={"SafeVault.sol": VULNERABLE.replace("contract Vault",
                                                       "contract SafeVault")},
            compiler="solc", compiler_version="0.8.20"),
    })
    config = PipelineConfig(
        chain_id=1, address=ADDRESS, control_address=CONTROL,
        repository="blackheart",
        findings_root=str(tmp_path / "findings"),
        evidence_root=str(tmp_path / "evidence"),
        reports_root=str(tmp_path / "reports"),
        client=client, in_scope=True, authorization_gate_passed=True,
    )
    with authorized_execution(self_test_record(),
                              ExecutionTarget(name="ingest:Vault", repository="blackheart"),
                              "test"):
        result = run_pipeline(config)
    assert result.verification["checks"]["control_integrity"]["passed"] is False
    assert result.status == "CERTIFIED_LEAD"


def test_an_unverified_address_is_not_a_model(tmp_path):
    client = FakeClient({})
    config = PipelineConfig(
        chain_id=1, address=ADDRESS, repository="blackheart",
        findings_root=str(tmp_path / "findings"),
        evidence_root=str(tmp_path / "evidence"),
        reports_root=str(tmp_path / "reports"),
        client=client,
    )
    result = run_pipeline(config)
    assert result.status == "NOT_VERIFIED"
    assert result.model is None
    assert result.finding_id == ""


def test_a_mismatched_compatibility_record_blocks_before_the_model(tmp_path):
    result = _run(tmp_path, repository="not-blackheart",
                  compatibility=self_test_record())
    assert result.status == "BLOCKED"
    assert result.model is None
    assert result.finding_id == ""
    assert not (tmp_path / "findings").exists()


def test_the_cli_runs_the_loop_and_returns_zero_on_a_verified_result(tmp_path, monkeypatch):
    from blackheart.cli import main

    fake_client = FakeClient({
        ADDRESS.lower(): _bundle(ADDRESS, VULNERABLE),
        CONTROL.lower(): _bundle(CONTROL, CLEAN),
    })
    def fake_attest(chain_id, address, client=None):
        bundle = fake_client.fetch(chain_id, address)  # the CLI supplies no client
        from blackheart.verified_source import Attestation
        return Attestation(chain_id=chain_id, address=address.lower(),
                           status=bundle.status, bundle=bundle,
                           files=sorted(bundle.files), compiler=bundle.compiler_version,
                           reason="verified source fetched")

    monkeypatch.setattr("blackheart.pipeline.attest", fake_attest)
    code = main([
        "pipeline", "--chain-id", "1", "--address", ADDRESS,
        "--control-address", CONTROL, "--repository", "blackheart",
        "--findings", str(tmp_path / "findings"),
        "--evidence", str(tmp_path / "evidence"),
        "--reports", str(tmp_path / "reports"),
        "--in-scope", "--authorized", "--report", "--json",
    ])
    assert code == 0
    assert (tmp_path / "findings" / "findings.jsonl").exists()
    # The CLI has no runtime binding, so the finding is a lead: it is recorded,
    # but no submittable report is written for a non-live deployment.
    assert not list((tmp_path / "reports").glob("*.md"))


def test_no_authority_blocks_before_the_model(tmp_path):
    from blackheart.toolchain.enforce import no_authority

    client = FakeClient({ADDRESS.lower(): _bundle(ADDRESS, VULNERABLE)})
    config = PipelineConfig(
        chain_id=1, address=ADDRESS, repository="blackheart",
        findings_root=str(tmp_path / "findings"),
        evidence_root=str(tmp_path / "evidence"),
        reports_root=str(tmp_path / "reports"),
        client=client,
    )
    with no_authority():
        result = run_pipeline(config)
    assert result.status == "BLOCKED"
    assert result.model is None
    assert not (tmp_path / "findings").exists()


def test_the_optional_mutation_audit_is_a_stage_not_a_finding_upgrade(tmp_path):
    result = _run(tmp_path, mutation_audit=True)
    stage = next(s for s in result.stages if s.stage == "mutate")
    assert stage.status in ("TRUSTWORTHY", "WEAK")
    assert result.mutation
    # The audit informs the invariant, it does not change the verdict by itself.
    assert result.status == "VERIFIED"


# --------------------------------------------------------------------------- #
# The report stage runs the triage gate: only a CONFIRMED finding is reported.
# --------------------------------------------------------------------------- #

def _live_confirmed_record(address: str) -> object:
    from blackheart.findings import FindingRecord

    return FindingRecord(
        finding_id="P-1", title="unprotected mint", target=address, component="Vault",
        severity="high", authorizations=["scope: Acme"], status="CONFIRMED",
        evidence_ids=["ev-1"], verification_result="reproduced by an independent engine",
        reviewer="reviewer-model", review_independence="INDEPENDENT_MODEL",
        deployment_truth={
            "status": "SOURCE_VERIFIED", "address": address, "chain_id": 1,
            "source_status": "verified", "source_bound": True,
            "runtime_binding": {"status": "EXACT", "bound": True},
        },
    )


def _report_stage(tmp_path, record):
    from blackheart.pipeline import PipelineResult, _write_report_if_live

    result = PipelineResult(address=record.target, chain_id=1, status="VERIFIED")
    config = PipelineConfig(address=record.target, chain_id=1, write_report=True,
                            reports_root=str(tmp_path / "reports"), repository="blackheart")
    _write_report_if_live(result, record, FindingRepository(tmp_path / "findings"), config)
    return result, (tmp_path / "reports")


def test_the_report_stage_writes_only_a_confirmed_evidence_gated_finding(tmp_path):
    result, reports = _report_stage(tmp_path, _live_confirmed_record(ADDRESS))
    assert [s.status for s in result.stages] == ["WRITTEN"], result.stages
    assert list(reports.glob("*.md"))


def test_the_report_stage_refuses_a_strongly_supported_finding_on_a_live_deployment(tmp_path):
    """A live deployment is not enough: the verdict must be CONFIRMED."""
    record = _live_confirmed_record(ADDRESS)
    record.status = "STRONGLY_SUPPORTED"
    result, reports = _report_stage(tmp_path, record)
    assert [s.status for s in result.stages] == ["REFUSED"]
    assert "not CONFIRMED" in result.stages[0].summary
    assert not list(reports.glob("*.md"))


def test_the_report_stage_refuses_a_confirmed_flag_without_the_evidence_gate(tmp_path):
    record = _live_confirmed_record(ADDRESS)
    record.evidence_ids = []
    record.verification_result = ""
    result, reports = _report_stage(tmp_path, record)
    assert [s.status for s in result.stages] == ["REFUSED"]
    assert "evidence_ids" in result.stages[0].summary
    assert not list(reports.glob("*.md"))


def test_a_larger_applications_cap_raises_the_scaled_sequence_budget():
    """The work cap is an operator knob, not a constant wall.

    A composed protocol's alphabet is wide, so a fixed sequence budget is scaled
    down until ``sequences * alphabet`` fits; raising only the sequence budget
    changed nothing. The cap must be settable, or a wide model can never be
    searched deeper than a few thousand sequences.
    """
    from blackheart.assurance.certify import build_alphabet
    from blackheart.ingest.solidity import scan_source
    from blackheart.ingest.synthesize import synthesize
    from blackheart.pipeline import PipelineConfig, _scaled_sequence_budget

    target, _ = synthesize(scan_source(
        "contract A { uint256 public x;"
        " function f(uint256 a) external { x += a; } }", "A.sol")[0])
    assert len(build_alphabet(target)) > 1
    small = _scaled_sequence_budget(
        PipelineConfig(certify_max_sequences=10_000_000,
                       max_applications=10_000), target)
    big = _scaled_sequence_budget(
        PipelineConfig(certify_max_sequences=10_000_000,
                       max_applications=10_000_000), target)
    assert big > small
