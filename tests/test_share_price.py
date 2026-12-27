"""The share-price invariant (a payout that does not burn its share).

A contract whose ether backs a share supply has a price -- the ether each share
can claim. A payout that leaves without reducing the supply lowers it, and the
remaining holders absorb the difference (the DAO ``splitDAO`` re-entry is the
historical shape). The model derives ``share-price-never-falls`` when the
contract reads its own balance, has a share supply and a payable entry, breaks
it on the vulnerable twin, and the guarded twin (which burns the share first)
holds it.
"""
from __future__ import annotations

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

HERE = Path(__file__).parent / "fixtures" / "share_price"


def _model(name):
    path = HERE / f"{name}.sol"
    contracts = [c for c in scan_source(path.read_text(), str(path))
                 if c.kind == "contract"]
    return synthesize(contracts[0])


def test_the_invariant_is_derived():
    _, report = _model("VulnerableBank")
    assert "share-price-never-falls" in report.invariants


def test_a_withdraw_that_keeps_the_supply_lowers_the_price():
    target, _ = _model("VulnerableBank")
    state = target.reset()
    assert target.step(state, "deposit", "attacker", {"__value__": 100}) is True
    assert target.step(state, "deposit", "victim", {"__value__": 100}) is True
    assert state["totalSupply"] == 200
    assert target.step(state, "withdraw", "attacker", {}) is True
    # 100 wei now backs 200 shares: the price halved.
    assert state["__balance__"] == 100
    assert state["totalSupply"] == 200
    assert state["__price_fell__"] == 1


def test_the_guarded_twin_holds_the_price():
    target, _ = _model("GuardedBank")
    state = target.reset()
    assert target.step(state, "deposit", "attacker", {"__value__": 100}) is True
    assert target.step(state, "deposit", "victim", {"__value__": 100}) is True
    assert target.step(state, "withdraw", "attacker", {}) is True
    # The share was burned before the ether left: 100 wei backs 100 shares.
    assert state["__balance__"] == 100
    assert state["totalSupply"] == 100
    assert state.get("__price_fell__", 0) == 0


def test_the_certifier_breaks_it_on_the_vulnerable_and_not_the_guarded():
    vulnerable, _ = _model("VulnerableBank")
    cert = certify(vulnerable, CertifyConfig(max_depth=3))
    assert cert.broke
    assert any(v["invariant_id"] == "share-price-never-falls"
               for v in cert.violations)

    guarded, _ = _model("GuardedBank")
    clean = certify(guarded, CertifyConfig(max_depth=3))
    assert not clean.broke
