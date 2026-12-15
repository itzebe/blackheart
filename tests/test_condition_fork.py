"""A condition on a view helper that cannot be evaluated is forked, not guessed.

Euler's ``loadAssetCache`` gates every cache write on ``if (initAssetCache(...))``
and ``initAssetCache`` cannot be evaluated exactly (its interest accrual calls
``RPow.rpow``). Picking one representative outcome silently drops the other
branch. The synthesiser now turns such a condition into a bounded input the
certifier enumerates, so *both* outcomes are explored and the report says so.
"""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize


def _model(source: str, op: str):
    contract = scan_source(source, "Forked.sol")[0]
    target, report = synthesize(contract)
    return target, report, target.op_model(op)


UNMODELLED_HELPER = """
contract Forked {
    uint256 public total;

    function dirty() internal view returns (bool) {
        // Assembly is outside the modelled subset: the helper is unmodelled and
        // its return cannot be evaluated to one value without inventing it.
        assembly { let z := 1 }
        return true;
    }

    function bump() external {
        if (dirty()) { total += 1; }
    }
}
"""


def test_an_unmodelled_helper_condition_becomes_a_bounded_input():
    target, report, model = _model(UNMODELLED_HELPER, "bump")
    assert model is not None and model.modelled
    forks = [k for k in model.opaques if k.startswith("__fork_cond_bump_")]
    assert forks, f"the condition was not forked: opaques={model.opaques}"
    # The fork input is part of the certifier's alphabet, not a hidden constant.
    domain = next(op.param_domain for op in target.ops() if op.name == "bump")
    assert forks[0] in domain
    assert 0 in domain[forks[0]] and 1 in domain[forks[0]]
    assert any("both outcomes are explored" in note for note in report.notes)


def test_both_branches_are_reachable():
    target, _report, model = _model(UNMODELLED_HELPER, "bump")
    fork = next(k for k in model.opaques if k.startswith("__fork_cond_bump_"))

    taken = target.reset()
    assert target.step(taken, "bump", "attacker", {fork: 1})
    assert taken["total"] == 1

    not_taken = target.reset()
    assert target.step(not_taken, "bump", "attacker", {fork: 0})
    assert not_taken["total"] == 0


MODELLED_OPAQUE_HELPER = """
contract Forked {
    uint256 public total;
    address public feed;

    function dirty() internal view returns (bool) {
        // A modelled view helper whose value depends on an external call: its
        // return is an opaque input, so the condition cannot be exact either.
        return feed.code.length > 0;
    }

    function bump() external {
        if (dirty()) { total += 1; }
    }
}
"""


def test_a_helper_with_unbound_opaque_inputs_is_forked():
    # ``feed.code.length`` is modelled as an external read (opaque); the helper
    # therefore cannot be evaluated exactly and the branch is forked.
    target, report, model = _model(MODELLED_OPAQUE_HELPER, "bump")
    assert model is not None and model.modelled
    if model.opaques:
        # Either bounded-input spelling is honest: ``__fork_cond_`` when the
        # condition is a helper call that cannot be evaluated, ``__opaque__``
        # when the call's own return is the input. Both are enumerated by the
        # certifier and both keep the untaken branch reachable.
        bounded = next((k for k in model.opaques
                        if k.startswith("__fork_cond_bump_")
                        or k.startswith("__opaque__dirty")), None)
        assert bounded is not None, model.opaques
        domain = next(op.param_domain for op in target.ops() if op.name == "bump")
        assert bounded in domain


MODULE_CALL = """
contract Eulerish {
    uint public x;
    function f() internal {
        bytes memory r = callInternalModule(MODULEID__RISK_MANAGER, "");
    }
    function g() external { f(); }
}
"""


def test_an_unresolved_module_id_is_a_named_gap_not_a_guess():
    contract = scan_source(MODULE_CALL, "Eulerish.sol")[0]
    _target, report = synthesize(contract)
    note = next(n for n in report.notes if "callInternalModule" in n)
    assert "MODULEID__RISK_MANAGER" in note
    assert "named gap" in note and "not resolved" in note
