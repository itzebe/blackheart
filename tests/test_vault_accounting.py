"""The vault-accounting invariant (DVDF "Unstoppable" denial of service).

``convertToShares(totalSupply) == totalAssets`` is the flash-loan check. A
donation that moves the asset total without issuing shares breaks it and the next
flash loan reverts. The equality is vacuous with no shares.
"""
from __future__ import annotations

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

HERE = Path(__file__).parent / "fixtures" / "vault_accounting"


def _model(name):
    path = HERE / f"{name}.sol"
    contracts = [c for c in scan_source(path.read_text(), str(path))
                 if c.kind == "contract"]
    target, report = synthesize(contracts[0])
    return target, report


def _accounting(target):
    return next(i for i in target.invariants()
                if i.inv_id == "vault-accounting:shares-equal-assets")


def test_the_invariant_is_derived():
    _, report = _model("VulnerableVault")
    assert "vault-accounting:shares-equal-assets" in report.invariants


def test_a_donation_breaks_the_equality():
    target, _ = _model("VulnerableVault")
    state = target.reset()
    assert target.step(state, "deposit", "attacker", {"assets": 100}) is True
    assert _accounting(target).evaluate(state) is True
    assert target.step(state, "donate", "attacker", {"assets": 1000}) is True
    assert _accounting(target).evaluate(state) is False


def test_the_guarded_twin_rejects_the_donation():
    target, _ = _model("GuardedVault")
    state = target.reset()
    assert target.step(state, "deposit", "attacker", {"assets": 100}) is True
    assert target.step(state, "donate", "attacker", {"assets": 1000}) is False
    assert _accounting(target).evaluate(state) is True


def test_the_certifier_finds_it_on_the_vulnerable_not_the_guarded():
    vulnerable, _ = _model("VulnerableVault")
    cert = certify(vulnerable, CertifyConfig(max_depth=2))
    assert any(v["invariant_id"] == "vault-accounting:shares-equal-assets"
               for v in cert.violations)

    guarded, _ = _model("GuardedVault")
    clean = certify(guarded, CertifyConfig(max_depth=2))
    assert not clean.violations
