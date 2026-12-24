"""The attacker holds the token a gate asks about, and only when it is a token.

A ``require(balanceOf(msg.sender) > 0)`` gate is a *precondition* an attacker
satisfies by buying the token, not a privilege -- but seeding it on a ledger the
contract owes would invent a deposit. Four refusals keep the seed honest, and
each is a case here: a mint credits only (no debit), a bank credits in one
operation and debits in another (never the same one), and a ledger a *payable*
operation credits is a claim on the contract's ether (the DAO's
``TokenCreation`` fallback).
"""

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize


def _target(src: str, name: str):
    surfaces = {c.name: c for c in scan_source(src, "t.sol")}
    target, report = synthesize(surfaces[name], registry=surfaces)
    return target, report


TOKEN = """
pragma solidity 0.8.20;
contract Stakers {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
    function claimReward() external {
        require(balanceOf[msg.sender] > 0, "HOLD");
    }
}
"""

MINT_ONLY = """
pragma solidity 0.8.20;
contract Batch {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        totalSupply += amount;
    }
    function claimReward() external {
        require(balanceOf[msg.sender] > 0, "HOLD");
    }
}
"""

BANK = """
pragma solidity 0.8.20;
contract Bank {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }
    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "BAL");
        balanceOf[msg.sender] -= amount;
        totalSupply -= amount;
    }
}
"""

PAYABLE_CLAIM = """
pragma solidity 0.8.20;
contract Raise {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
    function () external payable {
        balanceOf[msg.sender] += msg.value;
        totalSupply += msg.value;
    }
}
"""


def test_a_transfer_token_lets_the_attacker_hold_one_unit():
    target, _ = _target(TOKEN, "Stakers")
    state = target.reset()
    assert state["balanceOf"] == {"attacker": 1}
    assert state["totalSupply"] == 1
    # The holder gate is reachable now, which is the whole point of the seed.
    assert target.step(state, "claimReward", "attacker", {})


def test_the_seed_conserves_the_supply():
    target, _ = _target(TOKEN, "Stakers")
    state = target.reset()
    assert sum(state["balanceOf"].values()) == state["totalSupply"]


def test_the_seed_is_named_in_the_report():
    _, report = _target(TOKEN, "Stakers")
    assert any("bought precondition" in note for note in report.notes)


def test_a_mint_credits_only_so_the_attacker_is_not_seeded():
    target, _ = _target(MINT_ONLY, "Batch")
    state = target.reset()
    assert state["balanceOf"] == {}
    assert state["totalSupply"] == 0
    assert not target.step(state, "claimReward", "attacker", {})


def test_a_bank_credits_and_debits_in_different_operations():
    target, _ = _target(BANK, "Bank")
    state = target.reset()
    assert state["balanceOf"] == {}, "a deposit must not be invented"
    assert state["totalSupply"] == 0
    assert not target.step(state, "withdraw", "attacker", {"amount": 1})


def test_a_payable_claim_on_ether_is_never_seeded():
    target, report = _target(PAYABLE_CLAIM, "Raise")
    state = target.reset()
    assert state["balanceOf"] == {}
    assert state["totalSupply"] == 0
    assert not any("bought precondition" in note for note in report.notes)
