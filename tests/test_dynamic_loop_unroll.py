"""A loop over a state array is unrolled *guarded*, so its count is exact.

``for (i = 0; i < length_; i++) { if (...) { ... } }`` used to be refused
outright: the loop matcher required a brace-free body, and any state-derived
bound was rejected as an under-approximation. That left a reward distributor's
whole accounting unmodelled. Each iteration is now emitted as ``if (k < bound)
{ body }`` and the bound is evaluated against the live state, so a one-element
array runs exactly one iteration; only a loop longer than ``MAX_UNROLL`` is
approximated, and that is recorded in the report's notes.
"""

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import MAX_UNROLL, synthesize

SOURCE = """
pragma solidity ^0.8.20;

library MathLib {
    function scale(uint256 amount_, uint256 decimals_) internal pure returns (uint256) {
        return amount_ * (10 ** (18 - decimals_));
    }
}

contract Rewards {
    uint256[] public entries;
    uint256 public total;
    uint256 public calls;

    function distribute() external {
        uint256 length_ = entries.length;
        for (uint256 i = 0; i < length_; i++) {
            if (entries[i] == 0) continue;
            total += entries[i];
        }
        calls += 1;
    }

    function scaleOne(uint256 value_, uint256 decimals_) external {
        total = (value_ - 1).scale(decimals_);
    }
}
"""


def _target():
    contract = next(c for c in scan_source(SOURCE, "T.sol") if c.name == "Rewards")
    libraries = {c.name: c for c in scan_source(SOURCE, "T.sol") if c.kind == "library"}
    registry = dict(libraries)
    registry[contract.name] = contract
    return synthesize(contract, registry=registry)


def test_a_loop_with_a_nested_block_and_a_state_bound_is_modelled():
    target, report = _target()
    assert "distribute" in report.modelled_ops, report.unmodelled_statements


def test_the_state_bound_is_recorded_as_a_bounded_unroll():
    _, report = _target()
    assert any("loop bound `length_`" in note for note in report.notes), report.notes


def test_the_guarded_unroll_runs_exactly_as_many_iterations_as_the_state_holds():
    target, _ = _target()
    for length, expected in ((0, 0), (1, 5), (2, 10)):
        state = target.reset()
        state["entries"] = {index: 5 for index in range(length)}
        assert target.step(state, "distribute", "attacker", {})
        assert state["total"] == expected, (length, state)


def test_a_continue_guard_skips_the_rest_of_its_iteration():
    target, _ = _target()
    state = target.reset()
    state["entries"] = {0: 0, 1: 7}
    target.step(state, "distribute", "attacker", {})
    assert state["total"] == 7


def test_an_extension_method_inlines_the_library_helper():
    target, report = _target()
    model = target.op_model("scaleOne")
    assert model.modelled, model.unmodelled
    assert any(call.op == "scale" and not call.receiver for call in model.calls), \
        [(call.receiver, call.op) for call in model.calls]


def test_the_unroll_cap_is_finite():
    assert MAX_UNROLL >= 2


def test_a_qualified_library_call_is_inlined_not_linked():
    """``Lib.fn(x)`` is code inlined at the call site, never an external link.

    A library cannot be deployed on its own, so a call to one has no parameter
    map to infer and used to mark every computing function unmodelled. It is now
    a bare helper call, and visibility does not decide it: ``external pure`` is
    merged exactly like ``internal``.
    """
    source = """
pragma solidity ^0.8.20;
library Calc {
    function twice(uint256 value_) external pure returns (uint256) {
        return value_ * 2;
    }
}
contract Uses {
    uint256 public total;
    function bump(uint256 value_) external { total = Calc.twice(value_); }
}
"""
    contracts = scan_source(source, "T.sol")
    contract = next(c for c in contracts if c.name == "Uses")
    registry = {c.name: c for c in contracts}
    target, report = synthesize(contract, registry=registry)
    model = target.op_model("bump")
    assert model.modelled, model.unmodelled
    assert any(call.op == "twice" and not call.receiver for call in model.calls)


def test_and_short_circuits_so_a_guarded_chunk_never_reads_past_the_end():
    """``k < length_ && entries[k] == 0`` must not read ``entries[k]`` when the
    array is shorter than the unroll: Solidity short-circuits, and so must the
    model, or every guarded iteration after the last element aborts the step."""
    target, _ = _target()
    state = target.reset()
    state["entries"] = {}
    assert target.step(state, "distribute", "attacker", {})
    assert state["total"] == 0


def test_a_convergence_while_is_guarded_not_counter_substituted():
    """A binary search reassigns its own variable (``lo = mid + 1``). A counter
    substitution corrupts it into ``0 = mid + 1`` -- an invalid statement that
    silently drops the whole operation. It must be modelled as guarded
    iterations of the body as written, and the under-approximation recorded.
    """
    from blackheart.ingest.synthesize import _unroll

    body = ("while (lo < hi) { mid = (lo + hi) / 2; "
            "if (a[mid] < x) { lo = mid + 1; } else { hi = mid; } }")
    notes: list[str] = []
    out, changed = _unroll(body, frozenset(), notes)

    assert changed
    assert "lo = mid + 1" in out          # the reassignment survives
    assert "0 = mid" not in out           # never counter-substituted
    assert out.count("if (lo < hi)") == MAX_UNROLL
    assert notes and "under-approximated" in notes[0]
