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

HERE = Path(__file__).parent / "fixtures"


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


# --------------------------------------------------------------------------- #
# The same four forms end to end: a vulnerable contract reproduces with its
# guarded twin executed as the control, and the twin alone stays clean.
# --------------------------------------------------------------------------- #
from blackheart.pipeline import PipelineConfig, run_source_pipeline  # noqa: E402


def _pipeline(tmp_path, source: str, contract: str, control: str = "",
              depth: int = 3, name: str = "Pair.sol"):
    path = tmp_path / name
    path.write_text(source, encoding="utf-8")
    kwargs = dict(
        source_path=str(path), contract_name=contract, max_depth=depth,
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    )
    if control:
        kwargs.update(control_source=str(path), control_contract=control)
    return run_source_pipeline(PipelineConfig(**kwargs))


def _control_passed(result) -> bool | None:
    return (result.verification.get("checks", {})
            .get("control_integrity", {}).get("passed"))


CLAIMS_V = """
pragma solidity 0.8.20;
contract ClaimsV {
    struct Claim { uint256 owed; }
    mapping(address => Claim) public claims;
    function fund() external payable { claims[msg.sender].owed += msg.value; }
    function withdraw() external {
        uint256 a = claims[msg.sender].owed;
        payable(msg.sender).transfer(a);
    }
}
"""
CLAIMS_G = CLAIMS_V.replace("contract ClaimsV", "contract ClaimsG").replace(
    "        payable(msg.sender).transfer(a);",
    "        claims[msg.sender].owed = 0;\n        payable(msg.sender).transfer(a);")


def test_a_mapping_to_struct_write_reproduces_end_to_end(tmp_path):
    source = CLAIMS_V + CLAIMS_G
    vulnerable = _pipeline(tmp_path, source, "ClaimsV", control="ClaimsG", depth=2)
    assert vulnerable.status == "REPRODUCED", vulnerable.to_dict()
    assert vulnerable.invariant_id.endswith("ether:solvency:claims")
    assert _control_passed(vulnerable) is True
    guarded = _pipeline(tmp_path, source, "ClaimsG", depth=2, name="Twin.sol")
    assert guarded.status == "NO_VIOLATION", guarded.to_dict()


POOLS_V = """
pragma solidity 0.8.20;
contract PoolsV {
    struct Pool { uint256 owed; }
    Pool[] public pools;
    function fund(uint256 i) external payable { pools[i].owed += msg.value; }
    function take(uint256 i) external { payable(msg.sender).transfer(pools[i].owed); }
}
"""
POOLS_G = """
pragma solidity 0.8.20;
contract PoolsG {
    struct Pool { uint256 owed; }
    Pool[] public pools;
    function fund(uint256 i) external payable { pools[i].owed += msg.value; }
    function take(uint256 i) external {
        uint256 a = pools[i].owed;
        pools[i].owed = 0;
        payable(msg.sender).transfer(a);
    }
}
"""


def test_an_array_of_structs_write_reproduces_end_to_end(tmp_path):
    source = POOLS_V + POOLS_G
    vulnerable = _pipeline(tmp_path, source, "PoolsV", control="PoolsG", depth=2)
    assert vulnerable.status == "REPRODUCED", vulnerable.to_dict()
    assert vulnerable.invariant_id.endswith("ether:solvency:pools")
    assert _control_passed(vulnerable) is True
    guarded = _pipeline(tmp_path, source, "PoolsG", depth=2, name="Twin.sol")
    assert guarded.status == "NO_VIOLATION", guarded.to_dict()


DISPATCH = """
pragma solidity 0.8.20;
contract Base {
    mapping(address => uint256) public owed;
    function deposit() external payable { owed[msg.sender] += msg.value; }
    function withdraw() public virtual {
        payable(msg.sender).transfer(owed[msg.sender]);
    }
    function drain() external { withdraw(); }
}
contract ChildSafe is Base {
    function withdraw() public override {
        uint256 a = owed[msg.sender];
        owed[msg.sender] = 0;
        payable(msg.sender).transfer(a);
    }
}
contract ChildVuln is Base { }
"""


def test_a_virtual_call_runs_the_override_end_to_end(tmp_path):
    """A root's vtable answers an internal virtual call with its override.

    The base contract is in a rooted run's link closure (the root inherits its
    state) but is not a deployment of the root. Letting the certifier start a
    transaction on it broke the base's invariant and reported it against the
    *guarded* child.
    """
    safe = _pipeline(tmp_path, DISPATCH, "ChildSafe", depth=2)
    assert safe.status == "NO_VIOLATION", safe.to_dict()
    vulnerable = _pipeline(tmp_path, DISPATCH, "ChildVuln",
                           control="ChildSafe", depth=2, name="Twin.sol")
    assert vulnerable.status == "REPRODUCED", vulnerable.to_dict()
    assert vulnerable.invariant_id.endswith("ether:solvency:owed")
    assert _control_passed(vulnerable) is True


DAO = """
pragma solidity ^0.4.24;
contract DaoV {
    mapping(address => uint256) public owed;
    function deposit() public payable { owed[msg.sender] += msg.value; }
    function withdraw() public {
        uint256 a = owed[msg.sender];
        if (!msg.sender.call.value(a)()) throw;
        owed[msg.sender] -= a;
    }
}
contract DaoG {
    mapping(address => uint256) public owed;
    function deposit() public payable { owed[msg.sender] += msg.value; }
    function withdraw() public {
        uint256 a = owed[msg.sender];
        owed[msg.sender] -= a;
        if (!msg.sender.call.value(a)()) throw;
    }
}
"""


def test_a_callback_ordering_reproduces_end_to_end(tmp_path):
    """``x.call.value(v)()`` is one call to ``x``, not a call to ``value``.

    The member chain used to leave a phantom unresolved edge, so the guarded
    twin came back INCOMPLETE instead of clean.
    """
    vulnerable = _pipeline(tmp_path, DAO, "DaoV", control="DaoG")
    assert vulnerable.status == "REPRODUCED", vulnerable.to_dict()
    assert vulnerable.invariant_id.endswith("ether:solvency:owed")
    assert _control_passed(vulnerable) is True
    guarded = _pipeline(tmp_path, DAO, "DaoG", depth=3, name="Twin.sol")
    assert guarded.status == "NO_VIOLATION", guarded.to_dict()


def test_unreadable_statements_block_a_clean_verdict(tmp_path):
    for body in ("assembly { let y := x } total += x;",
                 "while (x > 0) { x -= 1; } total += x;"):
        source = f"""
pragma solidity 0.8.20;
contract Unread {{
    uint256 public total;
    mapping(address => uint256) public balanceOf;
    function deposit(uint256 a) external {{ balanceOf[msg.sender] += a; total += a; }}
    function weird(uint256 x) external {{ {body} }}
}}
"""
        result = _pipeline(tmp_path, source, "Unread", depth=2, name="Unread.sol")
        assert result.status == "INCOMPLETE", (body, result.to_dict())
        reason = result.reasons[0]
        assert "outside the model" in reason or "untested" in reason.lower(), reason


POP_ARRAY = """
pragma solidity 0.8.20;
contract T {
    uint256[] public stored;
    mapping(address => uint256[]) public lists;

    function add(uint256 a) external { stored.push(a); }
    function drop() external { stored.pop(); }
    function addMine(uint256 a) external { lists[msg.sender].push(a); }
    function dropMine() external { lists[msg.sender].pop(); }
}
"""


def test_array_pop_is_a_length_mutation_not_an_external_call():
    """``arr.pop()`` is Solidity's array builtin, not a call to a contract
    named after the array. Modelled as a call it read as an unresolved receiver
    and made Compound's ``exitMarket`` a coverage gap."""
    target, report = _single(POP_ARRAY)
    for op in ("drop", "dropMine"):
        assert op in report.modelled_ops, report.unmodelled_ops
        model = next(m for m in target.op_models() if m.name == op)
        assert not [c for c in model.calls if c.op == "pop"], model.calls
        assert any(e.kind == "pop" for e in model.effects), model.effects

    # A push then a pop returns the model's array to its earlier size.
    state = target.reset()
    assert target.step(state, "add", "attacker", {"a": 7})
    assert state["stored"]
    before = len(state["stored"])
    assert target.step(state, "drop", "attacker", {})
    assert len(state["stored"]) == before - 1


def test_the_callgraph_does_not_treat_an_array_pop_as_a_call():
    surfaces = {c.name: c for c in scan_source(POP_ARRAY, "T.sol")}
    graph = infer_calls(surfaces)
    unresolved_ops = {u["callee_op"] for u in graph.unresolved}
    assert "pop" not in unresolved_ops, graph.unresolved


ALIAS_LENGTH = """
pragma solidity 0.8.20;
contract T {
    mapping(address => uint256) public m;
    mapping(address => T[]) public accountAssets;

    function walk() external {
        T[] memory userAssetList = accountAssets[msg.sender];
        uint256 len = userAssetList.length;
        for (uint256 i = 0; i < len; i++) { m[msg.sender] += 1; }
    }
}
"""


def test_a_local_alias_of_a_local_array_length_caps_the_unroll_at_max_array():
    """A local assigned ``<local array>.length`` is bounded by the array the
    model holds (``MAX_ARRAY``), not the larger caller-supplied ``MAX_UNROLL``.
    Following the alias keeps Compound's ``exitMarket`` loop small instead of
    blowing the per-function budget on dead iterations."""
    target, report = _single(ALIAS_LENGTH)
    assert "walk" in report.modelled_ops, report.unmodelled_ops
    model = next(m for m in target.op_models() if m.name == "walk")
    # Two guarded iterations (MAX_ARRAY), each a guard + a write, not eight.
    assert len(model.effects) <= 4, len(model.effects)
    assert not [n for n in report.notes if "unrolled to at most 8" in n], report.notes


def _forms_target():
    """The ``model_forms`` fixture: the two shapes that were read silently wrong."""
    path = HERE / "model_forms" / "IndexAndLength.sol"
    contracts = [c for c in scan_source(path.read_text(), str(path))
                 if c.kind == "contract"]
    target, _ = synthesize(contracts[0])
    return target


def test_a_postfix_increment_in_an_assignment_reads_the_old_length():
    """``uint id = xs.length++`` is ``uint id = xs.length; xs.length += 1``.

    Rewriting the whole statement to ``uint id = xs.length += 1`` made the
    assignment read the *post*-increment length, so the DAO created
    ``proposals[1]`` as its first proposal and every later index missed.
    """
    target = _forms_target()
    state = target.reset()
    assert target.step(state, "append", "attacker", {"v": 7}) is True
    assert state["xs"] == {0: 7}


def test_a_hex_literal_length_is_its_byte_length():
    """``data.length`` on ``0x`` is 0 bytes, not two characters."""
    target = _forms_target()
    empty = target.reset()
    assert target.step(empty, "takesEmpty", "attacker", {"data": "0x"}) is True
    assert target.step(empty, "takesOneByte", "attacker", {"data": "0x"}) is False

    one = target.reset()
    assert target.step(one, "takesOneByte", "attacker", {"data": "0x00"}) is True
    assert target.step(one, "takesEmpty", "attacker", {"data": "0x00"}) is False
