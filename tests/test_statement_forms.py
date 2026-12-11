"""Statement forms the model must read, each with its guarded twin.

B3 widens the statement model one form at a time. Every form is pinned by a
pair: the vulnerable shape is modelled (and, where it moves value, reachable),
and a twin with a guard that blocks the same write is not. A form the model
cannot read must stay ``UNMODELLED``; a silent skip is the failure mode these
tests exist to catch.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.ingest.callgraph import infer_calls
from blackheart.ingest.protocol import _REENTER_PARAM, build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize
from blackheart.toolchain.enforce import self_test_authority


def _single(source: str):
    surfaces = {contract.name: contract for contract in scan_source(source, "T.sol")}
    contract = surfaces["T"]
    return synthesize(contract, registry=surfaces)


MAPPING_TO_STRUCT = """
pragma solidity 0.8.20;
contract T {
    struct Acct { uint256 amount; uint256 debt; }
    mapping(address => Acct) public accts;

    function credit(uint256 a) external { accts[msg.sender].amount += a; }
}
"""

MAPPING_TO_STRUCT_GUARDED = """
pragma solidity 0.8.20;
contract T {
    struct Acct { uint256 amount; uint256 debt; }
    mapping(address => Acct) public accts;

    function credit(uint256 a) external {
        require(a <= 5);
        accts[msg.sender].amount += a;
    }
}
"""


def test_a_mapping_to_struct_write_is_modelled_and_a_guard_blocks_it():
    target, report = _single(MAPPING_TO_STRUCT)
    assert "credit" in report.modelled_ops
    assert "accts[msg.sender].amount" not in " ".join(report.unmodelled_statements)

    state = target.reset()
    assert target.step(state, "credit", "attacker", {"a": 10})
    assert state["accts"]["attacker"]["amount"] == 10

    guarded, _ = _single(MAPPING_TO_STRUCT_GUARDED)
    gstate = guarded.reset()
    assert not guarded.step(gstate, "credit", "attacker", {"a": 10})
    assert gstate.get("accts", {}).get("attacker", {}).get("amount", 0) == 0
    assert guarded.step(gstate, "credit", "attacker", {"a": 5})
    assert gstate["accts"]["attacker"]["amount"] == 5


ARRAY_OF_STRUCTS = """
pragma solidity 0.8.20;
contract T {
    struct Item { address owner; uint256 amount; }
    Item[] public items;

    function add(uint256 a) external {
        items.push(Item({owner: msg.sender, amount: a}));
    }
}
"""

ARRAY_OF_STRUCTS_GUARDED = """
pragma solidity 0.8.20;
contract T {
    struct Item { address owner; uint256 amount; }
    Item[] public items;

    function add(uint256 a) external {
        require(items.length < 1);
        items.push(Item({owner: msg.sender, amount: a}));
    }
}
"""


def test_an_array_of_struct_push_is_modelled_and_a_length_guard_blocks_it():
    target, report = _single(ARRAY_OF_STRUCTS)
    assert "add" in report.modelled_ops
    assert "items.push" not in " ".join(report.unmodelled_statements)

    state = target.reset()
    assert target.step(state, "add", "attacker", {"a": 7})
    assert state["items"] == {0: {"owner": "attacker", "amount": 7}}
    assert target.step(state, "add", "attacker", {"a": 8})
    assert state["items"][1] == {"owner": "attacker", "amount": 8}

    guarded, _ = _single(ARRAY_OF_STRUCTS_GUARDED)
    gstate = guarded.reset()
    assert guarded.step(gstate, "add", "attacker", {"a": 7})
    assert not guarded.step(gstate, "add", "attacker", {"a": 8})
    assert gstate["items"] == {0: {"owner": "attacker", "amount": 7}}


VIRTUAL = """
abstract contract Base { function ping() public virtual returns (uint256) { return 1; } }
contract Impl is Base { function ping() public override returns (uint256) { return 2; } }
contract T {
    Base public impl;
    uint256 public total;
    function go() external { total = impl.ping(); }
}
"""

AMBIGUOUS = """
abstract contract Base { function ping() public virtual returns (uint256) { return 1; } }
contract A is Base { function ping() public override returns (uint256) { return 2; } }
contract B is Base { function ping() public override returns (uint256) { return 3; } }
contract T {
    Base public impl;
    uint256 public total;
    function go() external { total = impl.ping(); }
}
"""


def _protocol(source: str):
    surfaces = {contract.name: contract for contract in scan_source(source, "P.sol")}
    with self_test_authority("statement-forms"):
        target, report = build_protocol(surfaces, infer_links=True, roots=("T",))
    return target, report


def test_a_base_typed_receiver_dispatches_to_the_one_concrete_implementation():
    surfaces = {contract.name: contract for contract in scan_source(VIRTUAL, "P.sol")}
    edges = [(edge.caller, edge.caller_op, edge.callee, edge.callee_op)
             for edge in infer_calls(surfaces).edges]
    assert edges == [("T", "go", "Impl", "ping")]

    target, _ = _protocol(VIRTUAL)
    state = target.reset()
    target.step(state, "T.go", "attacker", {})
    # ``Impl.ping`` returns 2; the abstract base's default 1 is not the code
    # that runs, so resolving by declared type must reach the override.
    assert state["T"]["total"] == 2


def test_two_concrete_implementations_stay_unmodelled_not_guessed():
    surfaces = {contract.name: contract for contract in scan_source(AMBIGUOUS, "P.sol")}
    assert infer_calls(surfaces).edges == ()

    target, _ = _protocol(AMBIGUOUS)
    state = target.reset()
    target.step(state, "T.go", "attacker", {})
    assert state["T"]["total"] == 0
    assert target.last_outcome == "UNMODELLED"
    assert any("impl.ping" in reason for reason in target.unmodelled_calls)


CALLBACK_AFTER_WRITE = """
pragma solidity ^0.4.24;
contract T {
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

CALLBACK_CEI = """
pragma solidity ^0.4.24;
contract T {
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


def _callback_target(source: str, tmp_path: Path):
    path = tmp_path / "T.sol"
    path.write_text(source)
    surfaces = {contract.name: contract for contract in scan_source(source, path.name)}
    with self_test_authority("statement-forms"):
        return build_protocol(surfaces)[0]


def test_a_callback_observes_only_the_writes_before_it(tmp_path):
    vulnerable = _callback_target(CALLBACK_AFTER_WRITE, tmp_path)
    state = vulnerable.reset()
    vulnerable.step(state, "T.deposit", "attacker", {"amount": 1})
    vulnerable.step(state, "T.withdraw", "attacker",
                   {"amount": 1, _REENTER_PARAM: "T.withdraw"})
    # The nested withdrawal re-read the balance the caller had not yet debited,
    # so the second debit underflowed: the write after the call was invisible.
    assert state["T"]["__wrapped__"] is True

    cei = _callback_target(CALLBACK_CEI, tmp_path)
    cstate = cei.reset()
    cei.step(cstate, "T.deposit", "attacker", {"amount": 1})
    cei.step(cstate, "T.withdraw", "attacker",
             {"amount": 1, _REENTER_PARAM: "T.withdraw"})
    assert cstate["T"].get("__wrapped__") is not True
    # The nested withdrawal saw the debited balance and reverted, which rolled
    # the outer call back: the attacker keeps the original deposit and gains
    # nothing. That is the guarded twin's whole point.
    assert cstate["T"]["balances"] == {"attacker": 1}
