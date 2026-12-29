"""``(a, b) = abi.decode(data, (T1, T2))`` binds each target to its own input.

Euler V1's ``executeSwap`` stores the two ``abi.decode`` halves into a struct
field and a local: ``(params.payload, path) = abi.decode(data, (bytes, bytes))``.
The ``abi.decode`` of a multi-type tuple collapses to one opaque, and the
``_TUPLE_VALUE_ASSIGN_RE`` handler splits that opaque into one bounded input per
target -- but it used to refuse a struct-field target (``params.payload``), which
left the whole operation unmodelled. It now accepts a struct/index target too.

The values are independent declared inputs, never a shared guess and never zero:
the two targets must receive *different* supplied values.
"""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

_TYPED = """
pragma solidity 0.8.20;
contract S {
    uint256 public last;
    function run(bytes calldata data) external {
        (uint a, uint b) = abi.decode(data, (uint, uint));
        last = a + b;
    }
}
"""

_FIELD = """
pragma solidity 0.8.20;
contract S {
    struct P { uint x; uint y; }
    uint256 public last;
    function run(bytes calldata data) external {
        P memory p;
        (p.x, p.y) = abi.decode(data, (uint, uint));
        last = p.x + p.y;
    }
}
"""


def _target(source: str):
    surfaces = {c.name: c for c in scan_source(source, "S.sol")}
    target, _report = synthesize(surfaces["S"], registry=surfaces)
    return target


def _opaque_keys(model) -> list[str]:
    return [e.value[1] for e in model.effects if e.value and e.value[0] == "opaque"]


def test_a_typed_tuple_declaration_binds_each_local_independently():
    target = _target(_TYPED)
    run = target.op_model("run")
    assert run.modelled
    keys = _opaque_keys(run)
    assert len(keys) == 2 and keys[0] != keys[1], "each target needs its own input"
    state = target.reset()
    assert target.apply_ordered(state, run, "attacker",
                                {keys[0]: 5, keys[1]: 7}, frame_out={}) is True
    assert dict(state).get("last") == 12


def test_a_struct_field_and_local_destructure_binds_both_independently():
    target = _target(_FIELD)
    run = target.op_model("run")
    assert run.modelled
    keys = _opaque_keys(run)
    assert len(keys) == 2 and keys[0] != keys[1]
    state = target.reset()
    assert target.apply_ordered(state, run, "attacker",
                                {keys[0]: 4, keys[1]: 9}, frame_out={}) is True
    assert dict(state).get("last") == 13
