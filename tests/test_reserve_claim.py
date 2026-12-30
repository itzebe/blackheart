"""A reserve the source itself says must be covered by the balance it holds.

The slot's name is a guess; a predicate helper is a statement. ``return
totalAssetsDepositedOrReserved <= token.balanceOf(address(this))`` is the
author writing the property down, so the model reads it (never invents it):
the caller's guard on that helper becomes a precondition the search explores
both ways, and the composition derives ``reserve-backing:<token>`` from the same
claim -- which is what makes a payout that leaves the recorded total untouched a
witness instead of an unmodelled call.
"""

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source, tree_registry
from blackheart.ingest.synthesize import synthesize

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "reserve_claim"


def _surfaces() -> dict:
    text = (FIXTURE / "ReserveClaim.sol").read_text(encoding="utf-8")
    return tree_registry(scan_source(text, "ReserveClaim.sol"))


def _certify(root: str, depth: int = 4, sequences: int = 1_000_000):
    target, _ = build_protocol(_surfaces(), infer_links=True, roots=(root,))
    return target, certify(target, CertifyConfig(
        max_depth=depth, max_sequences=sequences, price_findings=False))


def test_the_source_s_own_predicate_is_read_not_refused():
    registry = _surfaces()
    target, report = synthesize(registry["VulnerableClaimVault"], registry=registry)
    assert report.modelled_ops == ("deposit", "withdraw")
    assert target.reserve_claims == (
        ("totalAssetsDepositedOrReserved", "token"),)
    model = target.op_model("withdraw")
    assert model is not None
    # Both outcomes of the live-balance predicate are explored, and the model
    # says so instead of pretending the guard passed.
    assert ("opaque", "__solvency__isNotExternallyLiquidated") in model.guards
    assert any("both outcomes are explored" in line
               for line in model.guard_text)


def test_the_composition_derives_the_covering_claim():
    target, _ = _certify("VulnerableClaimVault")
    ids = {inv.inv_id for inv in target.invariants()}
    assert "VulnerableClaimVault:reserve-backing:ReserveToken" in ids


def test_a_payout_that_leaves_the_recorded_total_breaks_the_claim():
    _, cert = _certify("VulnerableClaimVault")
    assert cert.broke, cert.to_dict()
    assert any(v["invariant_id"] == "VulnerableClaimVault:reserve-backing:ReserveToken"
               for v in cert.violations)


def test_the_guarded_twin_holds_the_claim():
    target, cert = _certify("SafeClaimVault")
    ids = {inv.inv_id for inv in target.invariants()}
    assert "SafeClaimVault:reserve-backing:ReserveToken" in ids
    assert not any(":reserve-backing:" in v["invariant_id"]
                   for v in cert.violations)


def test_a_claim_inherited_from_a_base_still_derives():
    target, _ = _certify("InheritedClaimVault")
    ids = {inv.inv_id for inv in target.invariants()}
    assert "InheritedClaimVault:reserve-backing:ReserveToken" in ids


def test_a_predicate_that_reads_no_balance_claims_nothing():
    target, _ = _certify("UnclaimedVault")
    assert not [inv for inv in target.invariants() if ":reserve-backing:" in inv.inv_id]


def test_an_inherited_predicate_guards_a_derived_operation():
    """The base's body is gone from the merged surface: follow the bases."""
    registry = _surfaces()
    target, report = synthesize(registry["DerivedGuardedVault"], registry=registry)
    assert "withdrawAll" in report.modelled_ops
    model = target.op_model("withdrawAll")
    assert model is not None
    assert ("opaque", "__solvency__isNotExternallyLiquidated") in model.guards


def test_a_mid_body_guard_on_the_predicate_is_a_step_condition():
    registry = _surfaces()
    target, report = synthesize(registry["MidBodyClaimVault"], registry=registry)
    assert "skim" in report.modelled_ops
