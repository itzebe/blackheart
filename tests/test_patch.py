"""The minimal control a certificate implies, and the proof it holds.

The patch is a *model* patch: it proves a witness is specific to a missing
authorization check. It is never a finding, and a violation it cannot control
(missing debit, wrong arithmetic) is ``NOT_APPLICABLE`` rather than guarded.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize
from blackheart.pipeline import PipelineConfig, run_source_pipeline
from blackheart.patch import Patch, control_for, prove_patch, synthesise_patch
from blackheart.toolchain.enforce import self_test_record

UNGUARDED_OWNER = """
pragma solidity 0.8.20;
contract Access {
    address public owner;
    uint256 public total;
    function setOwner(address who) external { owner = who; }
    function deposit(uint256 amount) external { total += amount; }
}
"""

GUARDED_OWNER = """
pragma solidity 0.8.20;
contract Access {
    address public owner;
    uint256 public total;
    function setOwner(address who) external {
        require(msg.sender == owner, "not owner");
        owner = who;
    }
    function deposit(uint256 amount) external { total += amount; }
}
"""

SOLVENCY_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "solvency"


def _target(source: str, name: str = "Access.sol"):
    surfaces = scan_source(source, name)
    surface = next(s for s in surfaces if s.name in {"Access", "Bank"})
    target, _ = synthesize(surface, registry={s.name: s for s in surfaces})
    return target


def test_an_authorization_witness_yields_a_proven_guard():
    target = _target(UNGUARDED_OWNER)
    certificate = certify(target, CertifyConfig(max_depth=2))
    result = control_for(certificate, target, compatibility=self_test_record(),
                         repository="blackheart")
    assert result.status == "PROVEN", result.reason
    assert result.patch is not None
    assert result.patch.operation == "setOwner"
    assert result.patch.condition == "msg.sender == owner"
    assert result.target_violations and not result.patched_violations


def test_a_composed_authorization_witness_patches_the_named_contract():
    surfaces = {c.name: c for c in scan_source(UNGUARDED_OWNER, "Access.sol")}
    protocol, _ = build_protocol(surfaces)
    certificate = certify(protocol, CertifyConfig(max_depth=2))
    result = control_for(certificate, protocol, compatibility=self_test_record(),
                         repository="blackheart")
    assert result.status == "PROVEN", result.reason
    assert result.patch is not None
    assert result.patch.operation == "Access.setOwner"


def test_a_guarded_owner_write_has_no_authorization_witness():
    target = _target(GUARDED_OWNER)
    certificate = certify(target, CertifyConfig(max_depth=3))
    result = control_for(certificate, target, compatibility=self_test_record(),
                         repository="blackheart")
    assert result.status == "NOT_APPLICABLE"
    assert "no witness" in result.reason


def test_a_missing_debit_yields_a_proven_debit_patch():
    """A solvency violation's control is the debit the operation omitted."""
    files = {path.name: path.read_text(encoding="utf-8")
             for path in SOLVENCY_FIXTURE.glob("*.sol")}
    surfaces = {contract.name: contract for text in files.values()
                for contract in scan_source(text, "fixture.sol")}
    target, _ = build_protocol(surfaces, infer_links=True, roots=("VulnerableBank",))
    certificate = certify(target, CertifyConfig(
        max_depth=4, max_sequences=1_000_000, price_findings=False))
    assert certificate.violations, "the fixture must break its solvency invariant"
    result = control_for(certificate, target, compatibility=self_test_record(),
                         repository="blackheart")
    assert result.status == "PROVEN"
    assert result.patch.strategy == "solvency-debit"
    assert result.patch.operation == "VulnerableBank.withdraw"
    assert result.patch.statement == "balanceOf[msg.sender] -= amount;"


def test_the_guarded_twin_needs_no_patch():
    """The SafeBank debits the claim, so it has no solvency witness to control."""
    files = {path.name: path.read_text(encoding="utf-8")
             for path in SOLVENCY_FIXTURE.glob("*.sol")}
    surfaces = {contract.name: contract for text in files.values()
                for contract in scan_source(text, "fixture.sol")}
    target, _ = build_protocol(surfaces, infer_links=True, roots=("SafeBank",))
    certificate = certify(target, CertifyConfig(
        max_depth=4, max_sequences=1_000_000, price_findings=False))
    result = control_for(certificate, target, compatibility=self_test_record(),
                         repository="blackheart")
    assert result.status == "NOT_APPLICABLE"


def test_a_conservation_witness_is_not_derivable():
    """A token conservation violation is a code change, not a derivable control."""
    from blackheart.models import AttackStep
    files = {path.name: path.read_text(encoding="utf-8")
             for path in SOLVENCY_FIXTURE.glob("*.sol")}
    surfaces = {contract.name: contract for text in files.values()
                for contract in scan_source(text, "fixture.sol")}
    target, _ = build_protocol(surfaces, infer_links=True, roots=("VulnerableBank",))
    steps = [AttackStep(index=0, action="SolvencyToken.mint", actor="attacker",
                        params={"to": "attacker", "amount": 10})]
    assert synthesise_patch(
        target, steps, "SolvencyToken:conservation:balanceOf-totalSupply") is None


def test_a_patch_that_leaves_the_witness_alive_is_still_violates():
    target = _target(UNGUARDED_OWNER)
    from blackheart.patch import witness_from_certificate

    certificate = certify(target, CertifyConfig(max_depth=2))
    steps, invariant = witness_from_certificate(certificate)
    useless = Patch(strategy="authorization-guard", invariant=invariant,
                    operation="setOwner", condition="true", slot="owner",
                    guard=("bin", "==", ("num", 1), ("num", 1)),
                    detail="deliberately vacuous")
    result = prove_patch(target, useless, steps, compatibility=self_test_record(),
                         repository="blackheart")
    assert result.status == "NOT_APPLICABLE"
    assert "passes for the witness actor" in result.reason
    assert not result.proven


def test_a_witness_that_does_not_reproduce_proves_nothing():
    target = _target(UNGUARDED_OWNER)
    certificate = certify(target, CertifyConfig(max_depth=2))
    from blackheart.patch import witness_from_certificate

    steps, invariant = witness_from_certificate(certificate)
    patch = synthesise_patch(target, steps, invariant)
    assert patch is not None
    # The guarded twin never sees the witness: the target half of the proof
    # fails, so the patch is not credited.
    guarded = _target(GUARDED_OWNER)
    result = prove_patch(guarded, patch, steps, compatibility=self_test_record(),
                         repository="blackheart")
    assert result.status == "NOT_APPLICABLE"
    assert not result.proven


def test_a_record_that_does_not_bind_the_target_blocks_the_proof():
    """The gate decides, not this module: an unbound record is BLOCKED."""
    target = _target(UNGUARDED_OWNER)
    certificate = certify(target, CertifyConfig(max_depth=2))
    result = control_for(certificate, target, compatibility=self_test_record(),
                         repository="someone/else")
    assert result.status == "BLOCKED"
    assert "compatibility gate" in result.reason


def test_the_source_pipeline_records_the_derived_control(tmp_path):
    (tmp_path / "Access.sol").write_text(UNGUARDED_OWNER, encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(tmp_path), contract_name="Access", max_depth=2,
        write_finding=False, patch=True,
        evidence_root=str(tmp_path / "evidence")))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.patch["status"] == "PROVEN", result.patch
    assert result.patch["patch"]["operation"].endswith("setOwner")
