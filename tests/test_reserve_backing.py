"""A contract that records a reserve must hold at least that much.

The reserve is the contract's own statement of the backing it owes, so a payout
that moves tokens out without lowering it leaves the contract claiming backing it
no longer holds. The relation is derived only when the pairing is unambiguous:
one reserve slot and one token link. A two-token pool collapses both slots onto
one assumed token contract, so pairing them would compare merged holdings against
a single reserve and invent a violation -- that shape is left underived.
"""

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "reserve"
RESERVE_ID = "VulnerableReserve:reserve-backing:ReserveToken"


def _surfaces() -> dict:
    files = {p.name: p.read_text(encoding="utf-8") for p in FIXTURE.glob("*.sol")}
    return {c.name: c for text in files.values()
            for c in scan_source(text, "fixture.sol")}


def test_the_invariant_is_derived_for_a_single_token_reserve():
    target, _ = build_protocol(_surfaces(), infer_links=True, roots=("VulnerableReserve",))
    assert RESERVE_ID in {inv.inv_id for inv in target.invariants()}


def test_the_certifier_finds_a_payout_that_keeps_the_reserve():
    target, _ = build_protocol(_surfaces(), infer_links=True, roots=("VulnerableReserve",))
    cert = certify(target, CertifyConfig(
        max_depth=4, max_sequences=1_000_000, price_findings=False))
    assert cert.broke, cert.to_dict()
    assert any(v["invariant_id"] == RESERVE_ID for v in cert.violations)


def test_the_guarded_twin_holds_the_reserve():
    target, _ = build_protocol(_surfaces(), infer_links=True, roots=("SafeReserve",))
    cert = certify(target, CertifyConfig(
        max_depth=4, max_sequences=1_000_000, price_findings=False))
    assert not any(":reserve-backing:" in v["invariant_id"] for v in cert.violations)


def test_a_two_reserve_pool_is_left_underived_not_guessed():
    target, _ = build_protocol(_surfaces(), infer_links=True, roots=("AmbiguousPool",))
    assert not [inv for inv in target.invariants() if ":reserve-backing:" in inv.inv_id]


def test_a_reserve_backed_contract_is_not_also_accused_of_a_gift():
    target, _ = build_protocol(_surfaces(), infer_links=True, roots=("VulnerableReserve",))
    assert not [inv for inv in target.invariants() if ":outflow:" in inv.inv_id]
