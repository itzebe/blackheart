"""Explicit cross-contract outcomes: return, revert, or a named gap.

A model that treats an unmodelled call as success can invent a witness for a
call that never happened. These tests pin the opposite: the path aborts and the
reason is recorded, while a modelled call still executes atomically.
"""

from __future__ import annotations

from blackheart.ingest.protocol import Link, build_protocol
from blackheart.ingest.semantics import REVERTED, UNMODELLED
from blackheart.ingest.solidity import scan_source


def _protocol(source: str, *, links=()):
    surfaces = {c.name: c for c in scan_source(source, "Protocol.sol")}
    return build_protocol(surfaces, links=tuple(links))[0]


def test_an_unmodelled_callee_aborts_the_path_and_names_the_gap():
    source = """
    contract Callee {
        uint256 public x;
        function weird(uint256 a) external { assembly { mstore(0, a) } }
    }
    contract Caller {
        uint256 public touched;
        Callee public callee;
        function go() external { touched = 1; callee.weird(2); }
    }
    """
    protocol = _protocol(source)
    state = protocol.reset()
    protocol.step(state, "Caller.go", "attacker", {})
    assert protocol.last_outcome == UNMODELLED
    assert state["Caller"]["touched"] == 0
    assert any("weird" in gap for gap in protocol.unmodelled_calls)


def test_a_reverting_callee_restores_the_whole_protocol_state():
    source = """
    contract Callee {
        uint256 public x;
        function bump(uint256 a) external { require(a > 0); x += a; }
    }
    contract Caller {
        uint256 public touched;
        Callee public callee;
        function go(uint256 a) external { touched = 1; callee.bump(a); }
    }
    """
    protocol = _protocol(source)
    state = protocol.reset()
    protocol.step(state, "Caller.go", "attacker", {"a": 0})
    assert protocol.last_outcome == REVERTED
    assert state["Caller"]["touched"] == 0
    assert state["Callee"]["x"] == 0


def test_a_nested_external_call_propagates_through_two_contracts():
    source = """
    contract Leaf {
        uint256 public x;
        function ping() external { x += 1; }
    }
    contract Middle {
        Leaf public leaf;
        function mid() external { leaf.ping(); }
    }
    contract Top {
        Middle public middle;
        function top() external { middle.mid(); }
    }
    """
    protocol = _protocol(source)
    state = protocol.reset()
    protocol.step(state, "Top.top", "attacker", {})
    assert protocol.last_outcome == "COMPLETED"
    assert state["Leaf"]["x"] == 1


def test_an_explicit_parameter_map_can_rename_a_caller_argument():
    source = """
    contract Callee {
        uint256 public y;
        function bump(uint256 a) external { y += a; }
    }
    contract Caller {
        function go(uint256 b) external { }
    }
    """
    protocol = _protocol(
        source,
        links=(Link("Caller", "go", "Callee", "bump", param_map=(("b", "a"),)),),
    )
    state = protocol.reset()
    protocol.step(state, "Caller.go", "attacker", {"b": 7})
    assert protocol.last_outcome == "COMPLETED"
    assert state["Callee"]["y"] == 7


def test_a_missing_link_parameter_is_refused_not_fabricated_as_zero():
    source = """
    contract Callee {
        uint256 public y;
        function bump(uint256 a) external { y += a; }
    }
    contract Caller {
        function go(uint256 b) external { }
    }
    """
    protocol = _protocol(
        source, links=(Link("Caller", "go", "Callee", "bump"),))
    state = protocol.reset()
    protocol.step(state, "Caller.go", "attacker", {"b": 7})
    assert protocol.last_outcome == UNMODELLED
    assert state["Callee"]["y"] == 0
    assert any("parameter map" in gap for gap in protocol.unmodelled_calls)


def test_a_link_can_assign_a_callee_return_value_to_the_caller():
    source = """
    contract Oracle {
        uint256 public answer;
        function get() external view returns (uint256) { return answer + 7; }
    }
    contract Consumer {
        uint256 public seen;
        function read() external { }
    }
    """
    protocol = _protocol(
        source,
        links=(Link("Consumer", "read", "Oracle", "get",
                     return_map=(("seen", "answer"),)),),
    )
    state = protocol.reset()
    protocol.step(state, "Consumer.read", "attacker", {})
    assert protocol.last_outcome == "COMPLETED"
    assert state["Consumer"]["seen"] == 7


def test_a_nonreentrant_guard_refuses_a_recursive_entry():
    source = """
    contract Victim {
        uint256 public x;
        Callback public cb;
        function withdraw() external nonReentrant { x += 1; cb.ping(); x += 1; }
    }
    contract Callback {
        Victim public victim;
        function ping() external { victim.withdraw(); }
    }
    """
    protocol = _protocol(source)
    state = protocol.reset()
    protocol.step(state, "Victim.withdraw", "attacker", {})
    assert protocol.last_outcome == REVERTED
    assert state["Victim"]["x"] == 0


def test_an_unguarded_reentrant_call_stops_at_a_named_depth_limit():
    source = """
    contract Victim {
        uint256 public x;
        Callback public cb;
        function withdraw() external { x += 1; cb.ping(); x += 1; }
    }
    contract Callback {
        Victim public victim;
        function ping() external { victim.withdraw(); }
    }
    """
    protocol = _protocol(source)
    state = protocol.reset()
    protocol.step(state, "Victim.withdraw", "attacker", {})
    assert protocol.last_outcome == UNMODELLED
    assert state["Victim"]["x"] == 0
    assert any("reentrancy depth limit" in gap for gap in protocol.unmodelled_calls)


# --------------------------------------------------------------------------- #
# Interface/base-typed receivers and local external-call results
# --------------------------------------------------------------------------- #

def test_an_interface_typed_receiver_resolves_to_the_single_implementation():
    source = """
    interface IOracle {
        function get() external view returns (uint256);
    }
    contract Oracle is IOracle {
        uint256 public answer;
        function get() external view returns (uint256) { return answer + 7; }
    }
    contract Consumer {
        IOracle public oracle;
        uint256 public seen;
        function read() external {
            uint256 value = oracle.get();
            seen = value;
        }
    }
    """
    protocol = _protocol(source)
    state = protocol.reset()
    protocol.step(state, "Consumer.read", "attacker", {})
    assert protocol.last_outcome == "COMPLETED"
    assert state["Consumer"]["seen"] == 7


def test_an_ambiguous_interface_receiver_is_refused_not_guessed():
    source = """
    interface IOracle {
        function get() external view returns (uint256);
    }
    contract A is IOracle {
        function get() external view returns (uint256) { return 1; }
    }
    contract B is IOracle {
        function get() external view returns (uint256) { return 2; }
    }
    contract Consumer {
        IOracle public oracle;
        uint256 public seen;
        function read() external {
            uint256 value = oracle.get();
            seen = value;
        }
    }
    """
    protocol = _protocol(source)
    state = protocol.reset()
    protocol.step(state, "Consumer.read", "attacker", {})
    assert protocol.last_outcome == UNMODELLED
    assert state["Consumer"]["seen"] == 0
    assert any("ambiguous view receiver" in gap and "A, B" in gap
               for gap in protocol.unmodelled_calls)


def test_an_interface_typed_state_changing_call_resolves_to_its_implementation():
    source = """
    interface ICounter {
        function bump() external;
    }
    contract Counter is ICounter {
        uint256 public x;
        function bump() external { x += 1; }
    }
    contract Caller {
        ICounter public counter;
        function go() external { counter.bump(); }
    }
    """
    protocol = _protocol(source)
    state = protocol.reset()
    protocol.step(state, "Caller.go", "attacker", {})
    assert protocol.last_outcome == "COMPLETED"
    assert state["Counter"]["x"] == 1


def test_an_external_call_return_assigned_to_a_local_stays_local():
    source = """
    contract Oracle {
        uint256 public answer;
        function get() external view returns (uint256) { return answer + 7; }
    }
    contract Consumer {
        Oracle public oracle;
        uint256 public seen;
        function read() external {
            uint256 value = 0;
            value = oracle.get();
            seen = value;
        }
    }
    """
    protocol = _protocol(source)
    state = protocol.reset()
    protocol.step(state, "Consumer.read", "attacker", {})
    assert protocol.last_outcome == "COMPLETED"
    assert state["Consumer"]["seen"] == 7
    assert "value" not in state["Consumer"]


def test_an_external_call_return_assigned_to_state_is_written_once():
    source = """
    contract Oracle {
        uint256 public answer;
        function get() external view returns (uint256) { return answer + 7; }
    }
    contract Consumer {
        Oracle public oracle;
        uint256 public seen;
        function read() external { seen = oracle.get(); }
    }
    """
    protocol = _protocol(source)
    state = protocol.reset()
    protocol.step(state, "Consumer.read", "attacker", {})
    assert protocol.last_outcome == "COMPLETED"
    assert state["Consumer"]["seen"] == 7


def test_a_base_typed_receiver_with_two_concrete_types_is_ambiguous():
    source = """
    contract Base {
        uint256 public x;
        function bump() public virtual { x += 1; }
    }
    contract Derived is Base {
        function bump() public override { x += 2; }
    }
    contract Caller {
        Base public base;
        function go() external { base.bump(); }
    }
    """
    protocol = _protocol(source)
    state = protocol.reset()
    protocol.step(state, "Caller.go", "attacker", {})
    assert protocol.last_outcome == UNMODELLED
    assert state["Base"]["x"] == 0
    assert any("ambiguous receiver base.bump" in gap and "Base, Derived" in gap
               for gap in protocol.unmodelled_calls)


def test_a_tuple_return_binds_every_state_field():
    source = """
    contract Pair {
        function get() external view returns (uint256 x, uint256 y) {
            return (1, 2);
        }
    }
    contract Consumer {
        Pair public pair;
        uint256 public x;
        uint256 public y;
        function read() external { (x, y) = pair.get(); }
    }
    """
    protocol = _protocol(source)
    state = protocol.reset()
    protocol.step(state, "Consumer.read", "attacker", {})
    assert protocol.last_outcome == "COMPLETED"
    assert state["Consumer"]["x"] == 1
    assert state["Consumer"]["y"] == 2


def test_tuple_returns_fold_conditional_paths_per_component():
    source = """
    contract Pair {
        function get(bool flag) external view returns (uint256 x, uint256 y) {
            if (flag) return (1, 2);
            return (3, 4);
        }
    }
    contract Consumer {
        Pair public pair;
        uint256 public x;
        uint256 public y;
        function read(bool flag) external { (x, y) = pair.get(flag); }
    }
    """
    protocol = _protocol(source)
    for flag, expected in ((True, (1, 2)), (False, (3, 4))):
        state = protocol.reset()
        protocol.step(state, "Consumer.read", "attacker", {"flag": flag})
        assert protocol.last_outcome == "COMPLETED"
        assert (state["Consumer"]["x"], state["Consumer"]["y"]) == expected


def test_a_local_tuple_binds_before_later_expressions():
    source = """
    contract Pair {
        function get() external view returns (uint256 x, uint256 y) {
            return (1, 2);
        }
    }
    contract Consumer {
        Pair public pair;
        uint256 public seen;
        function read() external {
            uint256 a;
            uint256 b;
            (a, b) = pair.get();
            seen = a + b;
        }
    }
    """
    protocol = _protocol(source)
    state = protocol.reset()
    protocol.step(state, "Consumer.read", "attacker", {})
    assert protocol.last_outcome == "COMPLETED"
    assert state["Consumer"]["seen"] == 3


def test_a_tuple_arity_mismatch_is_unmodelled_not_partially_bound():
    source = """
    contract Pair {
        function get() external view returns (uint256 x, uint256 y) {
            return (1, 2);
        }
    }
    contract Consumer {
        Pair public pair;
        uint256 public x;
        uint256 public y;
        uint256 public z;
        function read() external { (x, y, z) = pair.get(); }
    }
    """
    protocol = _protocol(source)
    state = protocol.reset()
    protocol.step(state, "Consumer.read", "attacker", {})
    assert protocol.last_outcome == UNMODELLED
    assert state["Consumer"]["x"] == 0
    assert state["Consumer"]["y"] == 0
    assert state["Consumer"]["z"] == 0
    assert any("assignment needs 3" in gap for gap in protocol.unmodelled_calls)


def test_a_link_return_map_selects_a_named_tuple_component():
    source = """
    contract Pair {
        function get() external view returns (uint256 x, uint256 y) {
            return (1, 2);
        }
    }
    contract Consumer {
        Pair public pair;
        uint256 public seen;
        function read() external { }
    }
    """
    protocol = _protocol(
        source, links=(Link("Consumer", "read", "Pair", "get",
                            return_map=(("seen", "y"),)),))
    state = protocol.reset()
    protocol.step(state, "Consumer.read", "attacker", {})
    assert protocol.last_outcome == "COMPLETED"
    assert state["Consumer"]["seen"] == 2


def test_a_pool_state_change_survives_into_a_later_top_level_step():
    """A router call must leave the pool's reserve changed for the next step.

    This is the flash-loan shape: one top-level call moves the pool's state, and
    a later top-level call sees the moved state. A composition that reset the
    callee between steps would hide the drain.
    """
    source = """
    contract Pool {
        uint256 public reserve;
        function fund(uint256 a) external { reserve += a; }
        function take(uint256 a) external { require(reserve >= a); reserve -= a; }
    }
    contract Router {
        Pool public pool;
        function borrow(uint256 a) external { pool.take(a); }
    }
    """
    protocol = _protocol(source)
    state = protocol.reset()
    protocol.step(state, "Pool.fund", "attacker", {"a": 10})
    assert state["Pool"]["reserve"] == 10
    protocol.step(state, "Router.borrow", "attacker", {"a": 2})
    after_borrow = state["Pool"]["reserve"]
    assert after_borrow == 8
    protocol.step(state, "Pool.take", "attacker", {"a": 1})
    assert state["Pool"]["reserve"] == after_borrow - 1


def test_a_public_state_variable_getter_is_a_modelled_view():
    """``totalAssets()`` calling ``token.balanceOf(this)`` is not a gap.

    The getter has no body, but the ledger already holds its value; the coverage
    ledger and the view evaluator must agree that it is modelled, or a real
    ERC4626 surface is reported INCOMPLETE for a value it can read.
    """
    source = """
    contract Token {
        mapping(address => uint256) public balanceOf;
        function transfer(address to, uint256 amount) external returns (bool) {
            balanceOf[msg.sender] -= amount;
            balanceOf[to] += amount;
            return true;
        }
    }
    contract Vault {
        Token public token;
        function totalAssets() external view returns (uint256) {
            return token.balanceOf(address(this));
        }
    }
    """
    protocol = _protocol(
        source, links=(Link("Vault", "totalAssets", "Token", "balanceOf"),))
    state = protocol.reset()
    state["Token"]["balanceOf"]["Vault"] = 1234
    value = protocol.targets["Vault"].view_call(
        state["Vault"], "totalAssets", "attacker", (),
        on_view=protocol._make_on_view("Vault", state, "attacker"))
    assert value == 1234
    edges = [e for e in protocol.model_coverage.get("call_edges", [])
             if e.get("callee_op") == "balanceOf"]
    assert edges and all(e["status"] == "MODELLED" for e in edges)


def test_the_composition_cap_is_named_not_silent():
    """A bounded closure must say what it left out.

    The pipeline composes the whole recovered tree and bounds the call closure.
    An uncomposed contract stays an unresolved link (a gap); a silent cap would
    make the run read as complete when it is not.
    """
    from blackheart.ingest.solidity import scan_source
    from blackheart.ingest.protocol import build_protocol

    source = """
pragma solidity ^0.8.20;
contract A { function a(B b) external { b.b(); } }
contract B { function b(C c) external { c.c(); } }
contract C { function c(D d) external { d.d(); } }
contract D { function d() external {} }
"""
    contracts = {c.name: c for c in scan_source(source, "T.sol")}
    target, report = build_protocol(contracts, infer_links=True, name="A",
                                    roots=("A",), max_contracts=2)
    assert set(target.targets) == {"A", "B"}
    assert any("composition capped at 2 contract(s)" in note for note in report.notes)
    capped = next(n for n in report.notes if "composition capped" in n)
    assert "C" in capped or "D" in capped
