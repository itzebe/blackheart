"""The share-issuance invariant (ERC4626 inflation / "Unstoppable").

A deposit that takes assets but issues 0 shares keeps the assets. The model
derives ``round-trip:share-issuance`` when the contract has a share supply and a
deposit-like operation, breaks it on the vulnerable twin, and the guarded twin
(``require(shares > 0)``) rejects the same deposit.
"""
from __future__ import annotations

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

HERE = Path(__file__).parent / "fixtures" / "share_issuance"


def _model(name):
    path = HERE / f"{name}.sol"
    contracts = [c for c in scan_source(path.read_text(), str(path))
                 if c.kind == "contract"]
    target, report = synthesize(contracts[0])
    return target, report


def test_the_invariant_is_derived():
    _, report = _model("VulnerableVault")
    assert "round-trip:share-issuance" in report.invariants


def test_a_zero_share_deposit_breaks_the_invariant():
    target, _ = _model("VulnerableVault")
    state = target.reset()
    # The first deposit mints its 1 share; the second is rounded to 0 while the
    # assets stay in the contract.
    assert target.step(state, "deposit", "attacker", {"assets": 1}) is True
    assert state["totalShares"] == 1
    assert target.step(state, "deposit", "victim", {"assets": 1}) is True
    assert state["totalShares"] == 1  # the victim's assets were kept, no shares issued
    assert state["__zero_shares__"] == 1


def test_the_guarded_twin_rejects_the_same_deposit():
    target, _ = _model("GuardedVault")
    state = target.reset()
    assert target.step(state, "deposit", "attacker", {"assets": 1}) is True
    assert target.step(state, "deposit", "victim", {"assets": 1}) is False
    assert state.get("__zero_shares__", 0) == 0


def test_the_certifier_breaks_it_on_the_vulnerable_and_not_the_guarded():
    vulnerable, _ = _model("VulnerableVault")
    cert = certify(vulnerable, CertifyConfig(max_depth=2))
    assert cert.violations
    assert any(v["invariant_id"] == "round-trip:share-issuance"
               for v in cert.violations)

    guarded, _ = _model("GuardedVault")
    clean = certify(guarded, CertifyConfig(max_depth=2))
    assert not clean.violations
