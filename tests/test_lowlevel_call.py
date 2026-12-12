"""The modern spelling of the DAO withdrawal, read as the call it is.

``(bool success, ) = payable(_msgSender()).call{value: amount}("")`` is the
0.8-era form of ``if (!msg.sender.call.value(amount)()) throw;``: a
value-carrying low-level call to the actor, whose success the next line checks.
Before this construct was read, every such statement was unmodelled -- on
whitechain-labs/bridge-contracts it hid ``withdrawGasAccumulated`` and
``withdrawCoinLiquidity``, both native payouts to a caller-named address.

The cast is identity, so the receiver is normalised rather than refused:
``payable(address(uint160(x)))`` is ``x``. A receiver the model cannot resolve is
still unmodelled -- an attacker-chosen address is not invented as ``msg.sender``.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.ingest.protocol import _REENTER_PARAM, build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

VULNERABLE = """
pragma solidity ^0.8.20;

contract Bank {
    mapping(address => uint256) public balances;
    uint256 public total;

    function deposit(uint256 amount) public {
        balances[msg.sender] += amount;
        total += amount;
    }

    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount, "insufficient");
        (bool success, ) = payable(_msgSender()).call{value: amount}("");
        require(success, "failed");
        balances[msg.sender] -= amount;
        total -= amount;
    }
}
"""

UNCHECKED = """
pragma solidity ^0.8.20;

contract Bank {
    mapping(address => uint256) public balances;
    uint256 public total;

    function deposit(uint256 amount) public {
        balances[msg.sender] += amount;
        total += amount;
    }

    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount, "insufficient");
        (bool success, ) = payable(_msgSender()).call{value: amount}("");
        require(success, "failed");
        unchecked {
            balances[msg.sender] -= amount;
            total -= amount;
        }
    }
}
"""

CEI_SAFE = """
pragma solidity ^0.8.20;

contract Bank {
    mapping(address => uint256) public balances;
    uint256 public total;

    function deposit(uint256 amount) public {
        balances[msg.sender] += amount;
        total += amount;
    }

    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
        total -= amount;
        (bool success, ) = payable(_msgSender()).call{value: amount}("");
        require(success, "failed");
    }
}
"""


def _surfaces(source: str):
    return {contract.name: contract for contract in scan_source(source, "T.sol")}


def _model(source: str):
    contract = _surfaces(source)["Bank"]
    return synthesize(contract, registry=_surfaces(source))[0].op_model("withdraw")


def _target(source: str, tmp_path: Path):
    path = tmp_path / "T.sol"
    path.write_text(source)
    return build_protocol(_surfaces(source))[0]


def test_the_value_call_is_a_call_to_the_actor():
    model = _model(VULNERABLE)
    assert model is not None and model.modelled, model.unmodelled if model else None
    calls = [item for item in model.ordered if type(item).__name__ == "_Call"]
    assert len(calls) == 1
    assert calls[0].receiver == "msg.sender"
    assert calls[0].op == "call"
    assert calls[0].value == ("id", "amount")
    assert calls[0].assign_targets == ("success",)


def test_the_modern_spelling_reaches_the_callback_model():
    target, _report = build_protocol(_surfaces(VULNERABLE))
    domain = {op.name: op.param_domain for op in target.ops()}
    assert _REENTER_PARAM in domain["Bank.withdraw"]
    assert domain["Bank.withdraw"][_REENTER_PARAM][0] == "none"


def test_the_checked_twin_reverts_instead_of_paying_twice(tmp_path):
    """0.8 arithmetic is why the modern spelling of the DAO order is not theft.

    The re-entered withdrawal reads the balance the caller has not yet reduced
    and debits it a second time; the second debit underflows, and a checked
    underflow reverts the whole transaction. The model must report that, not
    invent a theft.
    """
    target = _target(VULNERABLE, tmp_path)
    state = target.reset()
    target.step(state, "Bank.deposit", "attacker", {"amount": 1})
    target.step(state, "Bank.withdraw", "attacker",
                {"amount": 1, _REENTER_PARAM: "Bank.withdraw"})
    assert target.last_outcome == "REVERTED"
    assert state["Bank"]["balances"] == {"attacker": 1}
    assert state["Bank"]["total"] == 1


def test_the_unchecked_twin_pays_twice(tmp_path):
    """The same order with `unchecked`: one deposit, two debits."""
    target = _target(UNCHECKED, tmp_path)
    state = target.reset()
    target.step(state, "Bank.deposit", "attacker", {"amount": 1})
    target.step(state, "Bank.withdraw", "attacker",
                {"amount": 1, _REENTER_PARAM: "Bank.withdraw"})
    assert target.last_outcome == "COMPLETED"
    assert state["Bank"]["__wrapped__"] is True
    assert state["Bank"]["balances"]["attacker"] != 1


def test_the_cei_twin_survives_the_reentry(tmp_path):
    target = _target(CEI_SAFE, tmp_path)
    state = target.reset()
    target.step(state, "Bank.deposit", "attacker", {"amount": 1})
    target.step(state, "Bank.withdraw", "attacker",
                {"amount": 1, _REENTER_PARAM: "Bank.withdraw"})
    # The re-entered withdrawal fails its own require, so the callback reverts
    # and the `require(success)` undoes the whole withdrawal: no second debit.
    assert target.last_outcome == "REVERTED"
    assert state["Bank"]["balances"] == {"attacker": 1}
    assert state["Bank"]["total"] == 1


def test_an_actor_named_receiver_is_declared_not_assumed():
    """A payout to an address the actor supplies is a recorded gap.

    The cast chain is identity, so the receiver resolves to the struct field --
    but the model does not know what code lives at that address, so it says so
    instead of guessing a callback or a known contract.
    """
    source = """
pragma solidity ^0.8.20;

contract Payee {
    struct Params { address toAddress; uint256 amount; }
    mapping(address => uint256) public balances;
    uint256 public total;

    function payOut(Params memory params) external {
        (bool success, ) = payable(address(uint160(uint256(params.toAddress))))
            .call{value: params.amount}("");
        require(success, "failed");
    }
}
"""
    contract = _surfaces(source)["Payee"]
    _target_model, report = synthesize(contract, registry=_surfaces(source))
    assert report.modelled_ops == ("payOut",)
    model = _target_model.op_model("payOut")
    assert model is not None
    assert [(call.receiver, call.op) for call in model.calls] == [
        ("params.toAddress", "call")]
    assert any("effects are applied only by a protocol composition" in note
               for note in report.notes)


def test_a_receiver_that_is_not_an_address_expression_stays_unmodelled():
    """``abi.decode`` is not a cast: the model cannot name the receiver."""
    source = """
pragma solidity ^0.8.20;

contract Payee {
    mapping(address => uint256) public balances;
    uint256 public total;

    function payOut(bytes memory data) external {
        (bool success, ) = payable(abi.decode(data, (address)))
            .call{value: 1}("");
        require(success, "failed");
    }
}
"""
    contract = _surfaces(source)["Payee"]
    _target_model, report = synthesize(contract, registry=_surfaces(source))
    assert "payOut" in report.unmodelled_ops
    assert any("payable(" in statement
               for statement in report.unmodelled_statements)
