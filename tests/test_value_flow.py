"""Value flow: what `msg.value` is, what a call moves, and what it costs.

Three claims are pinned here, and the third is the one that keeps the model
honest rather than trigger-happy:

  * a payable call carries an amount the actor chooses, and the contract's ether
    is the sum of what it took in minus what it paid out;
  * a payout that leaves without debiting the claim it settles is an ether
    solvency violation, and it is certified;
  * a balance that does not cover a payout means the payout does not happen --
    so the DAO order on a checked-arithmetic vault is *not* reported as a theft.

A ledger invented at zero would fail every payout of a contract whose ether came
from somewhere the model cannot see, so the ledger only exists when a payable
operation funds it.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

PAYABLE_BANK = """
pragma solidity ^0.8.0;

contract Bank {
    mapping(address => uint) public balances;
    uint public total;

    function deposit() public payable {
        balances[msg.sender] += msg.value;
        total += msg.value;
    }

    function withdraw(uint amount) public {
        require(balances[msg.sender] >= amount);
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] -= amount;
        total -= amount;
    }
}
"""

SWEEP_BANK = """
pragma solidity ^0.8.0;

contract Bank {
    mapping(address => uint) public balances;
    uint public total;

    function deposit() public payable {
        balances[msg.sender] += msg.value;
        total += msg.value;
    }

    function sweep() public { msg.sender.transfer(address(this).balance); }
}
"""

PAY_WITHOUT_DEBIT = """
pragma solidity ^0.8.0;

contract Vault {
    mapping(address => uint) public balances;
    uint public total;

    function deposit() public payable {
        balances[msg.sender] += msg.value;
        total += msg.value;
    }

    function withdraw(uint amount) public {
        require(balances[msg.sender] >= amount);
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
    }
}
"""


def _target(source: str, tmp_path: Path):
    path = tmp_path / "T.sol"
    path.write_text(source)
    return build_protocol({c.name: c for c in scan_source(source, path.name)})[0]


def _certify(target):
    return certify(target, CertifyConfig(max_depth=3, max_sequences=300_000,
                                         price_findings=False))


def test_msg_value_is_an_input_not_zero():
    contract = scan_source(PAYABLE_BANK, "T.sol")[0]
    target, _ = synthesize(contract)
    domain = {op.name: op.param_domain for op in target.ops()}
    assert domain["deposit"]["__value__"]
    # Zero is reachable (a payable function may require it); a deposit that
    # moves something is too.
    assert 0 in domain["deposit"]["__value__"]
    assert max(domain["deposit"]["__value__"]) > 0


def test_a_payable_call_credits_the_contract(tmp_path):
    target = _target(PAYABLE_BANK, tmp_path)
    state = target.reset()
    assert state["Bank"]["__balance__"] == 0
    target.step(state, "Bank.deposit", "attacker", {"__value__": 100})
    assert state["Bank"]["__balance__"] == 100
    assert state["Bank"]["balances"] == {"attacker": 100}


def test_a_payout_debits_the_contract(tmp_path):
    target = _target(PAYABLE_BANK, tmp_path)
    state = target.reset()
    target.step(state, "Bank.deposit", "attacker", {"__value__": 100})
    target.step(state, "Bank.withdraw", "attacker", {"amount": 100})
    assert target.last_outcome == "COMPLETED"
    assert state["Bank"]["__balance__"] == 0
    assert state["Bank"]["balances"] == {"attacker": 0}


def test_a_payout_beyond_the_balance_does_not_happen(tmp_path):
    target = _target(PAYABLE_BANK, tmp_path)
    state = target.reset()
    target.step(state, "Bank.deposit", "attacker", {"__value__": 1})
    # 5 was never deposited: the call fails, so `require(ok)` reverts the call
    # and the deposit stands. Nothing is invented.
    target.step(state, "Bank.withdraw", "attacker", {"amount": 5})
    assert target.last_outcome == "REVERTED"
    assert state["Bank"]["__balance__"] == 1
    assert state["Bank"]["balances"] == {"attacker": 1}


def test_the_ether_solvency_invariant_is_derived_and_breaks(tmp_path):
    target = _target(SWEEP_BANK, tmp_path)
    ids = [inv.inv_id for inv in target.invariants()]
    assert "Bank:ether:solvency:balances" in ids
    report = _certify(target)
    assert report.broke
    assert any(v["invariant_id"] == "Bank:ether:solvency:balances"
               for v in report.violations)
    witness = next(v for v in report.violations
                   if v["invariant_id"] == "Bank:ether:solvency:balances")
    assert [step["action"] for step in witness["minimal_sequence"]] == [
        "Bank.deposit", "Bank.sweep"]


def test_a_payout_that_debits_nothing_is_a_solvency_violation(tmp_path):
    target = _target(PAY_WITHOUT_DEBIT, tmp_path)
    report = _certify(target)
    assert any(v["invariant_id"] == "Vault:ether:solvency:balances"
               for v in report.violations)


def test_a_correct_bank_is_not_flagged(tmp_path):
    target = _target(PAYABLE_BANK, tmp_path)
    report = _certify(target)
    assert report.broke is False


def test_the_dao_order_is_not_a_theft_on_a_checked_vault(tmp_path):
    """The second payout has nothing to pay from: no transfer, no violation.

    On pre-0.8 arithmetic the same order wraps; on 0.8+ the balance rules it
    out. Reporting a theft here would be a false positive.
    """
    target = _target(PAYABLE_BANK, tmp_path)
    state = target.reset()
    target.step(state, "Bank.deposit", "attacker", {"__value__": 2})
    target.step(state, "Bank.withdraw", "attacker",
                {"amount": 2, "__reenter__": "Bank.withdraw"})
    # The re-entered withdraw has a claim but no ether left: the callback
    # reverts, so the outer withdrawal reverts and the deposit stands.
    assert target.last_outcome == "REVERTED"
    assert state["Bank"]["balances"] == {"attacker": 2}
    assert state["Bank"]["__balance__"] == 2


def test_an_exogenous_balance_is_a_declared_assumption():
    """No payable entry: the ether came from somewhere the model cannot see.

    The contract still pays it out, which is the bug worth reporting, so the
    ledger is modelled from a nominal start and the report says so. No solvency
    is asserted, because there is no claim ledger to assert it against.
    """
    source = """
pragma solidity ^0.8.0;
contract Pot {
    uint public total;
    function claim() public { msg.sender.transfer(address(this).balance); }
}
"""
    contract = scan_source(source, "T.sol")[0]
    target, report = synthesize(contract)
    assert "claim" in report.modelled_ops
    assert any("no modelled source" in note for note in report.notes)
    assert target.reset()["__balance__"] > 0
    assert not any(inv.inv_id.startswith("Pot:ether:solvency")
                   for inv in target.invariants())


def test_a_transfer_offers_no_reentry_but_a_call_does(tmp_path):
    """`transfer` forwards 2300 gas: a re-entry through it is unreachable."""
    target = _target(SWEEP_BANK + PAY_WITHOUT_DEBIT.replace("contract Vault", "contract Pull"), tmp_path)
    domains = {op.name: op.param_domain for op in target.ops()}
    assert "__reenter__" not in domains["Bank.sweep"]
    assert "__reenter__" in domains["Pull.withdraw"]


REWARD_LEDGER = """
pragma solidity ^0.8.24;
contract Rewards {
    struct UserData {
        uint256 deposited;
        uint256 pendingRewards;
        uint128 lastUpdate;
        uint128 claimLockEnd;
    }
    struct Details {
        uint256 distributedRewards;
        uint128 withdrawLockPeriodAfterStake;
    }
    mapping(address => UserData) public usersData;
    mapping(uint256 => Details) public rewardPoolsProtocolDetails;
    function stake(uint256 amount) external { usersData[msg.sender].deposited += amount; }
    function claim() external payable { usersData[msg.sender].pendingRewards = 0; }
}
"""


def test_a_reward_ledger_credited_without_ether_is_not_an_ether_claim():
    """A token-denominated reward ledger is not a debt against the ether balance.

    ``stake`` is not payable, so nothing funds an ether claim it credits. The
    old rule matched ``withdrawLockPeriodAfterStake`` on the substring "stake"
    and ``lastUpdate`` on the mapping name, and asserted the contract's ether
    covered a lock period and a timestamp -- a fabricated high-severity
    invariant rather than a weak one.
    """
    contract = scan_source(REWARD_LEDGER, "T.sol")[0]
    target, _ = synthesize(contract)
    assert not [inv for inv in target.invariants()
                if inv.inv_id.startswith("ether:solvency")], \
        [inv.inv_id for inv in target.invariants()]


def test_a_payable_deposit_still_funds_an_ether_solvency_claim():
    source = """
pragma solidity ^0.8.24;
contract Bank {
    mapping(address => uint256) public balances;
    function deposit() external payable { balances[msg.sender] += msg.value; }
    function withdraw() external {
        uint256 amount = balances[msg.sender];
        balances[msg.sender] = 0;
        payable(msg.sender).transfer(amount);
    }
}
"""
    contract = scan_source(source, "T.sol")[0]
    target, _ = synthesize(contract)
    assert [inv.inv_id for inv in target.invariants()
            if inv.inv_id.startswith("ether:solvency:balances")]
