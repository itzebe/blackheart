"""A bank that pays a withdrawal twice is caught by a cross-contract invariant.

The token's own ``sum(balanceOf) == totalSupply`` still holds when a bank reuses
a withdrawal balance: the bank merely drains its own token balance. The invariant
that matters is that the token balance the bank holds covers the sum of the
claims it records. These tests pin that derivation, the guarded twin, the
front-door pipeline reaching it, and the alphabet that makes it reachable.
"""

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, build_alphabet, certify
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.pipeline import PipelineConfig, run_source_pipeline

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "solvency"
ERC4626 = Path(__file__).resolve().parents[1] / "harnesses" / "erc4626" / "src"
SOLVENCY_ID = "VulnerableBank:solvency:balanceOf-SolvencyToken"


def _surfaces(directory: Path = FIXTURE) -> dict:
    files = {path.name: path.read_text(encoding="utf-8") for path in directory.glob("*.sol")}
    return {contract.name: contract for text in files.values()
            for contract in scan_source(text, "fixture.sol")}


def test_protocol_derives_a_solvency_invariant_for_a_bank():
    target, _ = build_protocol(_surfaces(), infer_links=True, roots=("VulnerableBank",))
    assert SOLVENCY_ID in {inv.inv_id for inv in target.invariants()}


def test_a_share_vault_is_not_misread_as_an_asset_claim():
    # An ERC4626 vault's balanceOf counts shares, not assets, and its asset calls
    # are modelled inside the vault rather than as a protocol link. No solvency
    # invariant may be derived for it.
    target, _ = build_protocol(_surfaces(ERC4626), infer_links=True)
    assert not [inv for inv in target.invariants() if ":solvency:" in inv.inv_id]


def test_the_certifier_finds_the_double_pay():
    target, _ = build_protocol(_surfaces(), infer_links=True, roots=("VulnerableBank",))
    cert = certify(target, CertifyConfig(
        max_depth=4, max_sequences=1_000_000, price_findings=False))
    assert cert.broke, cert.to_dict()
    assert any(v["invariant_id"] == SOLVENCY_ID for v in cert.violations)


def test_the_guarded_twin_holds_the_invariant():
    target, _ = build_protocol(_surfaces(), infer_links=True, roots=("SafeBank",))
    cert = certify(target, CertifyConfig(
        max_depth=4, max_sequences=1_000_000, price_findings=False))
    assert not any(":solvency:" in v["invariant_id"] for v in cert.violations)


def test_alphabet_covers_actor_values_in_address_domains():
    # The cap must not drop the attacker from an address-typed parameter just
    # because the contract names are declared first.
    target, _ = build_protocol(_surfaces(), infer_links=True, roots=("VulnerableBank",))
    mint_to = {entry.params["to"] for entry in build_alphabet(target)
               if entry.op == "SolvencyToken.mint"}
    assert "attacker" in mint_to


def test_pipeline_reaches_the_solvency_witness_with_a_clean_control(tmp_path):
    result = run_source_pipeline(PipelineConfig(
        source_path=str(FIXTURE), contract_name="VulnerableBank",
        protocol=True, max_depth=4, certify_max_sequences=1_000_000,
        control_source=str(FIXTURE), control_contract="SafeBank",
        in_scope=True, authorization_gate_passed=True, scope_reference="local-fixture",
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status in {"VERIFIED", "REPRODUCED"}, result.to_dict()
    assert result.invariant_id == SOLVENCY_ID
    assert result.verification["checks"]["control_integrity"]["passed"] is True
