"""The self-funded credit loop (Relay, January 2027).

The class: the deposit-recognition path credits an inbound transfer, and the
payout path emits one, so the protocol's own payment is counted as a fresh
deposit and its own float is paid out. No money moves; the protocol pays the
attacker with its balance. Three ways in reach the same loop -- the protocol's
own round trip, the same transfer credited twice, and a credit attributed to an
account that never funded it.

These tests assert the model breaks every way, the guarded twin holds, the
catalogue and coverage ledger name the same model, and the source rules fire
with a clean twin.
"""

from __future__ import annotations

import pytest

from blackheart.incidents import INCIDENTS, get as find_incident
from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.credit_loop_targets import CreditLoop, GuardedCreditLoop
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.registry import make_target
from blackheart.manipulation.catalog import BY_ID as PRIMITIVES
from blackheart.scan.engine import scan_text

#: Every way of manufacturing credit without money moving.
CREDIT_PATHS = ("self_transfer", "reindex", "spoof")


def _run(name: str, runs: int = 600, steps: int = 12):
    return StatefulFuzzer(
        make_target(name), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)
    ).run()


def _broken(target, path) -> tuple[list[str], object]:
    st = target.reset()
    for op, amount in path:
        target.step(st, op, "attacker", {"amount": amount})
    broken = [inv.inv_id for inv in target.invariants() if not inv.evaluate(st)]
    return broken, st


# --------------------------------------------------------------------------- #
# The non-vacuity contrast
# --------------------------------------------------------------------------- #

def test_the_vulnerable_model_breaks_and_the_guarded_twin_holds():
    v = _run("credit-loop")
    g = _run("credit-loop-guarded")

    assert v.failures, "the modelled attack must be findable"
    assert all(f.reachable_by_attacker for f in v.failures)
    broken = {f.inv_id for f in v.failures}
    assert "unpaid-receipts-cover-claims" in broken
    assert g.failures == [], "the guarded control must hold every invariant"


@pytest.mark.parametrize("op", CREDIT_PATHS)
def test_every_way_of_manufacturing_credit_breaks_the_invariant(op):
    """The class is not one call: three distinct recognition defects reach it."""
    broken, st = _broken(
        CreditLoop(), [("deposit", 1), (op, 100), ("claim", 100)]
    )
    assert "unpaid-receipts-cover-claims" in broken
    assert "payouts-never-exceed-receipts" in broken
    # 100 paid out against 1 actually received: the protocol funded the payout.
    assert st.paid_out == 100
    assert st.received == 1
    assert st.manufactured_credits == 1


@pytest.mark.parametrize("op", CREDIT_PATHS)
def test_the_guarded_twin_refuses_every_credit_path(op):
    broken, st = _broken(
        GuardedCreditLoop(), [("deposit", 1), (op, 100), ("claim", 100)]
    )
    assert broken == []
    # It paid only what it received; the manufactured credit was not honoured.
    assert st.paid_out == 1
    assert st.received == 1
    assert st.manufactured_credits == 0


def test_the_loop_repeats_the_way_the_incident_did():
    """Forty round trips, each counted as a deposit, is the reported shape."""
    t = CreditLoop()
    st = t.reset()
    t.step(st, "deposit", "attacker", {"amount": 1})
    for _ in range(40):
        t.step(st, "self_transfer", "attacker", {"amount": 100})
    t.step(st, "claim", "attacker", {"amount": 100})

    assert st.manufactured_credits == 40
    assert st.received == 1
    assert st.paid_out == 100
    # The protocol paid 100x what it took in, out of its own float.
    assert st.treasury < t.reset().treasury
    assert not t.invariants()[1].evaluate(st)  # payouts-never-exceed-receipts


def test_the_guarded_twin_is_the_same_protocol_with_controls_not_a_redesign():
    v, g = CreditLoop(), GuardedCreditLoop()
    vs, gs = v.reset(), g.reset()

    for t, st in ((v, vs), (g, gs)):
        t.step(st, "deposit", "attacker", {"amount": 1})

    # The one operation the twin refuses to credit.
    v.step(vs, "self_transfer", "attacker", {"amount": 100})
    g.step(gs, "self_transfer", "attacker", {"amount": 100})
    assert vs.credit["attacker"] == 101        # vulnerable credits the round trip
    assert gs.credit["attacker"] == 1          # guarded does not
    assert gs.last_effect == "ignored-self-transfer"


# --------------------------------------------------------------------------- #
# The catalogue, the coverage ledger and the ideation layer agree
# --------------------------------------------------------------------------- #

def test_the_incident_entry_names_a_registered_model_and_replays():
    entry = find_incident("relay-2027-credit-loop")
    assert entry is not None
    assert entry.category == "accounting-manipulation"
    assert entry.target == "credit-loop"
    assert entry.guarded == "credit-loop-guarded"
    assert entry.primitive == "self-funded-credit-loop"
    assert entry.rule == "sol-self-balance-credit"

    assert _run(entry.target).failures
    assert _run(entry.guarded).failures == [], "the catalogue entry must replay"


def test_the_catalogue_still_carries_the_entry():
    assert any(i.id == "relay-2027-credit-loop" for i in INCIDENTS)


def test_coverage_ledger_maps_the_class_to_a_modelled_category():
    row = [c for c in coverage_report() if c.category == "accounting-manipulation"][0]
    assert row.coverage.value == "modelled"
    assert any("credit-loop" in str(t) for t in row.targets)


def test_the_ideation_layer_names_the_mechanism():
    primitive = PRIMITIVES["self-funded-credit-loop"]
    assert primitive.family == "accounting"
    assert set(primitive.required_any) <= set(primitive.signals)
    assert "self-funded" in primitive.mechanism.lower() or "own" in primitive.mechanism


def test_the_matcher_proposes_the_class_on_the_shape():
    """A contract that credits an inbound transfer and pays out is a lead."""
    source = (
        "contract SolverVault {\n"
        "    mapping(address => uint256) public deposits;\n"
        "    uint256 public lastBalance;\n"
        "    address public relayer;\n"
        "    receive() external payable {\n"
        "        deposits[msg.sender] += address(this).balance - lastBalance;\n"
        "        lastBalance = address(this).balance;\n"
        "    }\n"
        "    function claim() external {\n"
        "        uint256 owed = deposits[msg.sender];\n"
        "        deposits[msg.sender] = 0;\n"
        "        (bool ok, ) = msg.sender.call{value: owed}(\"\");\n"
        "        require(ok);\n"
        "    }\n"
        "}"
    )
    from blackheart.ingest.solidity import scan_source
    from blackheart.manipulation.match import match_contract

    contract = scan_source(source, "Solver.sol")[0]
    leads = {c.primitive.id for c in match_contract(contract).leads}
    assert "self-funded-credit-loop" in leads


# --------------------------------------------------------------------------- #
# The source rules: the shape fires, the guarded twin is clean
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("vulnerable,guarded,rule", [
    (
        "function _settle() internal {\n"
        "    deposits[msg.sender] += address(this).balance - credited;\n"
        "}",
        "function _settle(uint256 amount) internal {\n"
        "    token.safeTransferFrom(msg.sender, address(this), amount);\n"
        "    deposits[msg.sender] += amount;\n"
        "}",
        "sol-self-balance-credit",
    ),
    (
        "receive() external payable {\n"
        "    deposits[msg.sender] += pendingRefund;\n"
        "}",
        "receive() external payable {\n"
        "    deposits[msg.sender] += msg.value;\n"
        "}",
        "sol-receive-credits-unfunded",
    ),
])
def test_the_rule_fires_on_the_shape_and_not_on_the_guarded_twin(
    vulnerable, guarded, rule
):
    fired = {f.rule for f in scan_text(vulnerable, "vault.sol", "Solidity")}
    assert rule in fired, f"{rule} did not fire; got {sorted(fired)}"
    clean = {f.rule for f in scan_text(guarded, "vault.sol", "Solidity")}
    assert rule not in clean, f"{rule} fired on the guarded twin"


# --------------------------------------------------------------------------- #
# The bounded-exhaustive certificate
# --------------------------------------------------------------------------- #

def test_the_bounded_certifier_breaks_it_and_the_twin_is_clean():
    """A fuzz run is "not found within budget"; this is the certificate."""
    from blackheart.assurance import CertifyConfig, certify

    cfg = CertifyConfig(max_depth=3, price_findings=False)
    vuln = certify(make_target("credit-loop"), cfg)
    assert vuln.exhaustive, vuln.verdict_line()
    broken = {
        v["invariant_id"] for v in vuln.violations if v["reachable_by_attacker"]
    }
    assert "unpaid-receipts-cover-claims" in broken, broken

    guard = certify(make_target("credit-loop-guarded"), cfg)
    assert guard.exhaustive, guard.verdict_line()
    assert not guard.broke, guard.violations
