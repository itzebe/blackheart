"""Literals, type references and casts: the source forms a model must not trip on.

Each case here was a real refusal measured across a corpus of contracts, and each
one hid an ordinary function from the model: a `1e18` scaling factor, a
`type(uint256).max` approval, an `address(uint160(x))` normalisation, a
`receive()` that funds a pot, or a `payable(msg.sender)` payout.
"""

from __future__ import annotations

from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import parse_expression, synthesize


def test_scaled_literals_are_exact():
    assert parse_expression("1e18") == ("num", 10 ** 18)
    assert parse_expression("2e6") == ("num", 2_000_000)
    assert parse_expression("1_000_000e18") == ("num", 10 ** 24)
    assert parse_expression("1.5e18") == ("num", 15 * 10 ** 17)


def test_hex_literals_parse():
    assert parse_expression("0xB1AC") == ("num", 0xB1AC)
    assert parse_expression("0xFF_FF") == ("num", 0xFFFF)


def test_hex_string_literals_are_one_opaque_value():
    """``hex"00"`` is bytes, not the identifier ``hex`` and a string.

    ``verifyInclusionProof(..., hex"", ...)`` in the OP Stack withdrawal path
    tokenised as two tokens and refused the whole function. The bytes are never
    interpreted, exactly like a plain string, so one opaque value is enough.
    """
    assert parse_expression('hex"00"') == ("str", 'hex"00"')
    assert parse_expression("hex''") == ("str", "hex''")
    assert parse_expression('unicode"ok"') == ("str", 'unicode"ok"')
    # An identifier that merely starts with ``hex`` stays an identifier.
    assert parse_expression("hexValue") == ("id", "hexValue")


def test_type_bounds_are_the_type_width():
    assert parse_expression("type(uint8).max") == ("num", 255)
    assert parse_expression("type(uint256).max") == ("num", 2 ** 256 - 1)
    assert parse_expression("type(bytes4).max") == ("num", 2 ** 32 - 1)
    assert parse_expression("type(int256).min") == ("num", -(2 ** 255))


def test_numeric_casts_are_identity():
    assert parse_expression("address(uint160(0xB1AC))") == ("num", 0xB1AC)
    assert parse_expression("uint128(x)") == ("id", "x")
    assert parse_expression("payable(msg.sender)") == ("sender",)


def test_receive_is_the_contract_s_ether_intake():
    source = """
pragma solidity ^0.8.0;
contract Pot {
    mapping(address => uint) public balances;
    receive() external payable {}
    function sweep() public { payable(msg.sender).transfer(address(this).balance); }
}
"""
    contract = scan_source(source, "T.sol")[0]
    target, report = synthesize(contract)
    assert "receive" in report.modelled_ops
    assert target.uses_ether
    assert target.reset()["__balance__"] == 0
    state = target.reset()
    assert target.apply_ordered(state, target.op_model("receive"), "attacker",
                                {"__value__": 100})
    assert state["__balance__"] == 100
    assert target.apply_ordered(state, target.op_model("sweep"), "attacker", {})
    assert state["__balance__"] == 0


def test_a_cast_around_the_receiver_does_not_change_whose_code_runs():
    source = """
pragma solidity ^0.8.0;
contract Pot {
    address public owner;
    function pay(address to, uint amount) public {
        (bool ok,) = payable(to).call{value: amount}("");
        require(ok);
    }
}
"""
    target, _ = build_protocol({c.name: c for c in scan_source(source, "T.sol")})
    domain = {op.name: op.param_domain for op in target.ops()}
    # Paying the actor is a callback it controls; paying anyone else is not.
    assert "__reenter__" in domain["Pot.pay"]


def test_an_unsourced_balance_is_a_declared_assumption_not_a_refusal():
    """The contract pays out ether it never took in: real, and worth modelling."""
    source = """
pragma solidity ^0.8.0;
contract Pot {
    address public owner;
    uint public total;
    function drain() public { payable(msg.sender).transfer(address(this).balance); }
}
"""
    contract = scan_source(source, "T.sol")[0]
    target, report = synthesize(contract)
    assert "drain" in report.modelled_ops
    assert any("no modelled source" in note for note in report.notes)
    state = target.reset()
    assert state["__balance__"] > 0
    assert target.apply_ordered(state, target.op_model("drain"), "attacker", {})
    assert state["__balance__"] == 0


def test_no_solvency_invariant_is_claimed_without_a_funded_ledger():
    source = """
pragma solidity ^0.8.0;
contract Pot {
    mapping(address => uint) public balances;
    function drain() public { payable(msg.sender).transfer(address(this).balance); }
}
"""
    contract = scan_source(source, "T.sol")[0]
    target, _ = synthesize(contract)
    assert not any(inv.inv_id.startswith("Pot:ether:solvency")
                   for inv in target.invariants())


def test_a_cast_of_a_chained_call_is_not_split_into_a_false_receiver():
    """``IPool(IDistributor(d).pool())`` is one expression, not two.

    ``_CAST_CALL_RE`` is greedy, so the cast used to be unwrapped to
    ``d).pool(`` -- a receiver naming a contract that does not exist. A call on
    that local then recorded an external call to a fabricated target. The cast
    is kept rather than dropped: its argument is a call, so the cast names the
    only type the receiver has.
    """
    source = """
pragma solidity ^0.8.24;
interface IPool { function check(uint256) external; }
interface IDistributor { function pool() external view returns (address); }
contract C {
    address public distributor;
    function go(uint256 i) external {
        IPool pool_ = IPool(IDistributor(distributor).pool());
        pool_.check(i);
    }
}
"""
    contract = next(c for c in scan_source(source, "T.sol") if c.name == "C")
    target, report = synthesize(contract)
    assert "go" in report.modelled_ops, report.unmodelled_statements
    receivers = [call.receiver for call in target.op_model("go").calls]
    assert "IPool(IDistributor(distributor).pool())" in receivers, receivers
    for receiver in receivers:
        assert receiver.count("(") == receiver.count(")"), receiver
