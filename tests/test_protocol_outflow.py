"""A token-holding contract with no accounting must not pay tokens out.

The flash-loan receiver shape: a contract holds tokens and pays them to whoever
calls into it, with nothing recorded that could owe the payout. A vault's payout
is a claim being settled and the solvency invariant covers it, so the outflow
invariant is derived only for a contract that keeps no per-actor claim.
"""

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.toolchain.enforce import self_test_authority

NAIVE_RECEIVER = """
pragma solidity ^0.8.0;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
    function approve(address spender, uint256 amount) external returns (bool);
}

contract NaiveReceiver {
    IERC20 public token;
    address public pool;

    constructor(IERC20 _token) { token = _token; }

    function setPool(address p) external {
        pool = p;
        token.approve(p, type(uint256).max);
    }

    function onFlashLoan(address, address, uint256, uint256, bytes calldata)
        external returns (bytes32) {
        require(msg.sender == pool, "not pool");
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
}

contract FlashLender {
    IERC20 public token;
    uint256 public fee = 1;

    constructor(IERC20 _token) { token = _token; }

    function flashLoan(address receiver, uint256 amount) external {
        token.transfer(receiver, amount);
        NaiveReceiver(receiver).onFlashLoan(msg.sender, address(token), amount, fee, "");
        token.transferFrom(receiver, address(this), amount + 1);
    }
}
"""

SAFE_VAULT = """
pragma solidity ^0.8.0;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract Vault {
    IERC20 public token;
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    constructor(IERC20 _token) { token = _token; }

    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount), "transferFrom");
        balances[msg.sender] += amount;
        totalSupply += amount;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "balance");
        balances[msg.sender] -= amount;
        totalSupply -= amount;
        require(token.transfer(msg.sender, amount), "transfer");
    }
}
"""


def _protocol(source: str, root: str):
    surfaces = {c.name: c for c in scan_source(source, "T.sol")}
    with self_test_authority("test"):
        return build_protocol(surfaces, infer_links=True, roots=(root,))


def _invariant(protocol, inv_id: str):
    return next(inv for inv in protocol.invariants() if inv.inv_id == inv_id)


def test_a_receiver_that_keeps_no_ledger_gets_the_outflow_invariant():
    protocol, _ = _protocol(NAIVE_RECEIVER, "NaiveReceiver")
    assert "NaiveReceiver:outflow:IERC20" in [i.inv_id for i in protocol.invariants()]


def test_a_vault_with_claims_is_covered_by_solvency_not_outflow():
    protocol, _ = _protocol(SAFE_VAULT, "Vault")
    ids = [i.inv_id for i in protocol.invariants()]
    assert "Vault:outflow:IERC20" not in ids, ids
    assert "Vault:conservation:balances-totalSupply" in ids, ids


def test_the_drain_is_reproduced_with_a_three_step_witness():
    protocol, _ = _protocol(NAIVE_RECEIVER, "NaiveReceiver")
    cert = certify(protocol, CertifyConfig(max_depth=3, max_sequences=400_000))
    assert cert.broke, "the receiver can be drained by anyone"
    violation = next(v for v in cert.violations
                     if v["invariant_id"] == "NaiveReceiver:outflow:IERC20")
    assert violation["length"] == 3
    assert violation["reachable_by_attacker"]


def test_a_payout_is_a_gift_only_when_the_step_moves_tokens_out():
    protocol, _ = _protocol(NAIVE_RECEIVER, "NaiveReceiver")
    state = protocol.reset()
    invariant = _invariant(protocol, "NaiveReceiver:outflow:IERC20")
    protocol.step(state, "IERC20.transfer", "victim",
                  {"to": "NaiveReceiver", "amount": 100})
    protocol.step(state, "NaiveReceiver.setPool", "attacker", {"p": "FlashLender"})
    assert invariant.holds(state), "a deposit into the receiver is not a payout"

    protocol.step(state, "FlashLender.flashLoan", "attacker",
                  {"receiver": "NaiveReceiver", "amount": 0})
    assert state["IERC20"]["balanceOf"]["NaiveReceiver"] == 99
    assert not invariant.holds(state)


def test_a_cast_receiver_runs_the_typed_contracts_code():
    protocol, _ = _protocol(NAIVE_RECEIVER, "NaiveReceiver")
    state = protocol.reset()
    protocol.step(state, "IERC20.transfer", "victim",
                  {"to": "NaiveReceiver", "amount": 10})
    protocol.step(state, "NaiveReceiver.setPool", "attacker", {"p": "FlashLender"})
    protocol.step(state, "FlashLender.flashLoan", "attacker",
                  {"receiver": "NaiveReceiver", "amount": 0})
    assert protocol.last_outcome == "COMPLETED", protocol.unmodelled_calls
    assert not protocol.unmodelled_calls, protocol.unmodelled_calls
    assert state["IERC20"]["balanceOf"]["NaiveReceiver"] == 9, "the fee was paid"


def test_a_contract_that_calls_the_target_is_composed_with_it():
    protocol, _ = _protocol(NAIVE_RECEIVER, "NaiveReceiver")
    assert "FlashLender" in protocol.targets, sorted(protocol.targets)
