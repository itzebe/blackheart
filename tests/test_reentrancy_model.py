"""The re-entrancy model: a call back to the actor is a callback, not a gap.

The classic DAO withdrawal is three things at once, and a model needs all three
to see it: the low-level call wrapped in ``if (!...) revert`` (so the call is a
statement at all), the receiver being the actor itself (so the actor may run
code there), and the debit sitting *after* the call (so the re-entered operation
reads a balance the caller has not yet reduced).

The tests below pin each part, and the pair that makes the model a control: the
same contract with the debit moved above the call must not break through the
re-entry, and a re-entrancy guard must actually block the nested call.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.protocol import _REENTER_PARAM, build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

VULNERABLE = """
pragma solidity ^0.4.24;

contract Dao {
    mapping(address => uint) public balances;
    uint public total;

    function deposit(uint amount) public {
        balances[msg.sender] += amount;
        total += amount;
    }

    function withdraw(uint amount) public {
        require(balances[msg.sender] >= amount);
        if (!msg.sender.call.value(amount)()) { throw; }
        balances[msg.sender] -= amount;
        total -= amount;
    }
}
"""

CEI_SAFE = """
pragma solidity ^0.4.24;

contract Dao {
    mapping(address => uint) public balances;
    uint public total;

    function deposit(uint amount) public {
        balances[msg.sender] += amount;
        total += amount;
    }

    function withdraw(uint amount) public {
        require(balances[msg.sender] >= amount);
        balances[msg.sender] -= amount;
        total -= amount;
        if (!msg.sender.call.value(amount)()) { throw; }
    }
}
"""

GUARDED = """
pragma solidity ^0.4.24;

contract Dao {
    mapping(address => uint) public balances;
    uint public total;
    bool internal entered;

    function deposit(uint amount) public {
        balances[msg.sender] += amount;
        total += amount;
    }

    function withdraw(uint amount) public {
        require(!entered);
        entered = true;
        require(balances[msg.sender] >= amount);
        if (!msg.sender.call.value(amount)()) { throw; }
        balances[msg.sender] -= amount;
        total -= amount;
        entered = false;
    }
}
"""


def _target(source: str, tmp_path: Path):
    path = tmp_path / "T.sol"
    path.write_text(source)
    surfaces = {c.name: c for c in scan_source(source, path.name)}
    return build_protocol(surfaces)[0]


def _model(source: str):
    contract = scan_source(source, "T.sol")[0]
    return synthesize(contract)[0].op_model("withdraw")


def test_a_call_wrapped_in_a_reverting_if_is_still_a_call():
    model = _model(VULNERABLE)
    assert model is not None and model.modelled
    calls = [item for item in model.ordered if type(item).__name__ == "_Call"]
    assert len(calls) == 1
    assert calls[0].receiver == "msg.sender"
    assert calls[0].require_return is True


def test_the_debit_stays_after_the_call():
    model = _model(VULNERABLE)
    kinds = [(type(item).__name__, getattr(item, "kind", "") or getattr(item, "op", ""))
             for item in model.ordered]
    assert kinds.index(("_Call", "call")) < kinds.index(("_Effect", "sub"))


def test_the_alphabet_offers_the_callback_only_where_the_actor_is_called():
    source = """
pragma solidity ^0.4.24;
contract Token { mapping(address => uint) public balanceOf; uint public totalSupply;
    function transfer(address to, uint amount) public returns (bool) {
        balanceOf[msg.sender] -= amount; balanceOf[to] += amount; return true; } }
contract Bank { mapping(address => uint) public balances; uint public total;
    function deposit(uint amount) public { balances[msg.sender] += amount; total += amount; }
    function withdraw(uint amount) public {
        require(balances[msg.sender] >= amount);
        if (!msg.sender.call.value(amount)()) { throw; }
        balances[msg.sender] -= amount; total -= amount; }
}
"""
    surfaces = {c.name: c for c in scan_source(source, "T.sol")}
    target, _ = build_protocol(surfaces)
    domain = {op.name: op.param_domain for op in target.ops()}
    assert _REENTER_PARAM in domain["Bank.withdraw"]
    assert domain["Bank.withdraw"][_REENTER_PARAM][0] == "none"
    # A token transfer is a call to a *known* contract: no callback choice.
    assert _REENTER_PARAM not in domain["Token.transfer"]


def test_a_callback_can_be_declined(tmp_path):
    target = _target(VULNERABLE, tmp_path)
    state = target.reset()
    target.step(state, "Dao.deposit", "attacker", {"amount": 1})
    target.step(state, "Dao.withdraw", "attacker",
                {"amount": 1, _REENTER_PARAM: "none"})
    assert target.last_outcome == "COMPLETED"
    assert state["Dao"]["balances"] == {"attacker": 0}
    assert state["Dao"]["total"] == 0


def test_a_callback_that_reenters_debits_twice(tmp_path):
    target = _target(VULNERABLE, tmp_path)
    state = target.reset()
    target.step(state, "Dao.deposit", "attacker", {"amount": 1})
    target.step(state, "Dao.withdraw", "attacker",
                {"amount": 1, _REENTER_PARAM: "Dao.withdraw"})
    # One deposit, two debits: the balance is gone and the arithmetic wrapped.
    assert target.last_outcome == "COMPLETED"
    assert state["Dao"]["balances"]["attacker"] != 0
    assert state["Dao"]["__wrapped__"] is True


def test_the_same_call_with_the_debit_first_survives_the_reentry(tmp_path):
    target = _target(CEI_SAFE, tmp_path)
    state = target.reset()
    target.step(state, "Dao.deposit", "attacker", {"amount": 1})
    target.step(state, "Dao.withdraw", "attacker",
                {"amount": 1, _REENTER_PARAM: "Dao.withdraw"})
    # The re-entered withdraw fails its own require, so the callback reverts
    # and the `if (!call) throw` undoes the whole withdrawal: no second debit.
    assert target.last_outcome == "REVERTED"
    assert state["Dao"]["balances"] == {"attacker": 1}
    assert state["Dao"]["total"] == 1
    assert "__wrapped__" not in state["Dao"]


def test_a_reentrancy_guard_blocks_the_nested_call(tmp_path):
    target = _target(GUARDED, tmp_path)
    state = target.reset()
    target.step(state, "Dao.deposit", "attacker", {"amount": 1})
    target.step(state, "Dao.withdraw", "attacker",
                {"amount": 1, _REENTER_PARAM: "Dao.withdraw"})
    assert target.last_outcome == "REVERTED"
    assert state["Dao"]["balances"] == {"attacker": 1}
    assert state["Dao"]["entered"] == 0


def test_a_reentry_is_never_given_a_parameter_the_caller_lacks():
    source = """
pragma solidity ^0.4.24;
contract C {
    mapping(address => uint) public balances;
    uint public total;
    function deposit(uint amount) public { balances[msg.sender] += amount; total += amount; }
    function setFee(uint fee) public { total = fee; }
    function withdraw(uint amount) public {
        require(balances[msg.sender] >= amount);
        if (!msg.sender.call.value(amount)()) { throw; }
        balances[msg.sender] -= amount; total -= amount;
    }
}
"""
    surfaces = {c.name: c for c in scan_source(source, "T.sol")}
    target, _ = build_protocol(surfaces)
    domain = {op.name: op.param_domain for op in target.ops()}
    # `setFee` needs a `fee` the caller does not carry: fabricating one would
    # invent a state change, so it is not offered.
    assert "C.setFee" not in domain["C.withdraw"][_REENTER_PARAM]
    assert "C.withdraw" in domain["C.withdraw"][_REENTER_PARAM]


def test_a_call_to_an_unknown_contract_is_still_a_gap(tmp_path):
    source = """
pragma solidity ^0.8.0;
interface IOracle { function poke() external; }
contract C {
    IOracle public oracle;
    uint public total;
    function read() public {
        oracle.poke();
        total += 1;
    }
}
"""
    surfaces = {c.name: c for c in scan_source(source, "T.sol")}
    target, _ = build_protocol(surfaces)
    state = target.reset()
    target.step(state, "C.read", "attacker", {})
    assert target.last_outcome == "UNMODELLED"
    assert any("oracle" in gap for gap in target.unmodelled_calls)


def test_certification_finds_the_reentry_witness(tmp_path):
    target = _target(VULNERABLE, tmp_path)
    report = certify(target, CertifyConfig(max_depth=2, max_sequences=400_000,
                                           price_findings=False))
    assert report.broke
    reentries = [
        violation for violation in report.violations
        if any(step["params"].get(_REENTER_PARAM, "none") != "none"
               for step in violation["minimal_sequence"])
    ]
    assert reentries, "no counterexample exercises the callback"


STATEMENT_FORM = """
pragma solidity ^0.4.24;

contract Dao {
    mapping(address => uint) public balances;
    uint public total;

    function deposit(uint amount) public {
        balances[msg.sender] += amount;
        total += amount;
    }

    function withdraw(uint amount) public {
        require(balances[msg.sender] >= amount);
        msg.sender.call.value(amount)("");
        balances[msg.sender] -= amount;
        total -= amount;
    }
}
"""


def test_a_statement_form_legacy_call_keeps_its_position():
    model = _model(STATEMENT_FORM)
    assert model is not None and model.modelled
    kinds = [(type(item).__name__, getattr(item, "kind", "") or getattr(item, "op", ""))
             for item in model.ordered]
    assert kinds.index(("_Call", "call")) < kinds.index(("_Effect", "sub"))


def test_a_gas_and_value_chained_call_parses():
    source = """
pragma solidity ^0.4.24;
contract C {
    uint public total;
    function k(uint a) public { msg.sender.call.gas(5000).value(a)(""); total = a; }
}
"""
    contract = scan_source(source, "T.sol")[0]
    model = synthesize(contract)[0].op_model("k")
    assert model is not None and model.modelled
    assert [item.receiver for item in model.ordered if hasattr(item, "receiver")] == ["msg.sender"]


def test_the_statement_form_dao_breaks_through_the_callback(tmp_path):
    target = _target(STATEMENT_FORM, tmp_path)
    state = target.reset()
    target.step(state, "Dao.deposit", "attacker", {"amount": 1})
    target.step(state, "Dao.withdraw", "attacker",
                {"amount": 1, _REENTER_PARAM: "Dao.withdraw"})
    assert state["Dao"]["__wrapped__"] is True


def test_the_control_never_breaks_through_the_callback(tmp_path):
    target = _target(CEI_SAFE, tmp_path)
    report = certify(target, CertifyConfig(max_depth=2, max_sequences=400_000,
                                           price_findings=False))
    through_callback = [
        violation for violation in report.violations
        if any(step["params"].get(_REENTER_PARAM, "none") != "none"
               for step in violation["minimal_sequence"])
    ]
    assert through_callback == []
