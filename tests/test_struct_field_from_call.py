"""A struct field written from an external call is a bounded input, never zero.

``swap.amountOut = ISwapRouterV3(router).exactInputSingle(...)`` is how Euler V1's
``Swap`` module records a DEX swap result. The return has no callee the model can
read, so it becomes a *declared input* the certifier explores -- never a silent
zero, which would make the downstream ``require(swap.amountOut >= min)`` wrongly
unreachable (a false clean). Two halves make it work: the qualified struct-literal
argument parses (``ISwapRouterV3.ExactInputSingleParams({...})``, whose struct lives
in a dependency the model may not carry), and the field's write binds the bounded
opaque when the callee is unlinked.

The guarded control is a literal: ``swap.amountOut = 5`` stays *exact* (not an
opaque), so the same downstream check must fail there when 5 does not clear it.
"""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

_HEADER = """
pragma solidity 0.8.20;

interface ISwapRouterV3 {
    function exactInputSingle(bytes calldata p) external returns (uint);
}

contract Swap {
    struct SwapCache { uint amountIn; uint amountOut; }
    address uniswapRouter;
    uint256 public last;
"""

_EXTERNAL = _HEADER + """
    function run(uint256 min) external {
        SwapCache memory swap = SwapCache(1, 0);
        swap.amountOut = ISwapRouterV3(uniswapRouter).exactInputSingle(
            ISwapRouterV3.ExactInputSingleParams({tokenIn: address(0), amountIn: 1}));
        require(swap.amountOut >= min);
        last = swap.amountOut;
    }
}
"""

_LITERAL = _HEADER + """
    function run(uint256 min) external {
        SwapCache memory swap = SwapCache(1, 0);
        swap.amountOut = 5;
        require(swap.amountOut >= min);
        last = swap.amountOut;
    }
}
"""


def _target(source: str):
    surfaces = {c.name: c for c in scan_source(source, "Swap.sol")}
    target, _report = synthesize(surfaces["Swap"], registry=surfaces)
    return target


def test_an_external_return_into_a_field_is_a_bounded_opaque():
    target = _target(_EXTERNAL)
    run = target.op_model("run")
    assert run.modelled
    call = next(c for c in run.calls if c.assign_lvalue is not None)
    assert call.assign_fallback is not None, "the field must be a declared input"
    key = call.assign_fallback[1]
    # The opaque is explored: a value that clears the check applies ...
    state = target.reset()
    assert target.apply_ordered(state, run, "attacker", {"min": 1, key: 5},
                                frame_out={}) is True
    assert dict(state).get("last") == 5
    # ... and one that does not, reverts -- the field is honoured, not zeroed.
    state = target.reset()
    assert target.apply_ordered(state, run, "attacker", {"min": 10, key: 5},
                                frame_out={}) is False


def test_a_literal_field_stays_exact_not_opaque():
    target = _target(_LITERAL)
    run = target.op_model("run")
    assert run.modelled
    assert not any(c.assign_lvalue is not None for c in run.calls)
    state = target.reset()
    assert target.apply_ordered(state, run, "attacker", {"min": 1},
                                frame_out={}) is True
    assert dict(state).get("last") == 5
    state = target.reset()
    # 5 is exact (not an opaque), so 5 >= 10 is false: the operation reverts.
    assert target.apply_ordered(state, run, "attacker", {"min": 10},
                                frame_out={}) is False
