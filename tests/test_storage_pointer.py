"""A struct storage pointer to a named state var is an alias, not a gap."""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import _parse_simple, synthesize

CASES = {
    "named struct": "contract C { struct S { uint v; } S s; function f() external { S storage x = s; x.v = 1; } }",
    "mapping element": "contract C { struct S { uint v; } mapping(uint=>S) items; function f(uint id) external { S storage x = items[id]; x.v = 1; } }",
    "nested field": "contract C { struct T { uint w; } struct S { T t; } S s; function f() external { T storage x = s.t; x.w = 1; } }",
}


def test_struct_storage_pointers_are_modelled():
    for name, src in CASES.items():
        c = next(x for x in scan_source(src, name + ".sol") if x.kind == "contract")
        _t, r = synthesize(c)
        assert r.modelled_ops == ("f",), name
        assert not r.unmodelled_ops, name


ERC7201 = """
contract C {
    struct Config { uint256 fee; }
    bytes32 private constant LOC =
        0xd2c383600158e3a8d8f404d93d74b6d55ca3dc78c5f2ac5ddb3facfb049d9b00;
    function _cfg() private pure returns (Config storage c) {
        assembly { c.slot := LOC }
    }
    function f(uint256 v) external { Config storage c = _cfg(); c.fee = v; }
}"""


def test_a_namespaced_pointer_binds_and_seeds_its_namespace():
    """``T storage x = _getStorage()`` is a reference, not the call's value.

    The call branch *succeeds* on this shape, so the pointer used to become an
    ordinary local and ``c.fee`` named nothing in state -- a silent wrong model.
    """
    c = next(x for x in scan_source(ERC7201, "C.sol") if x.kind == "contract")
    target, report = synthesize(c)
    assert report.modelled_ops == ("f",), report.unmodelled_ops
    effect = target._op_models["f"].effects[0]
    written = f"{effect.target}.{effect.member}" if effect.member else effect.target
    assert written == "__ns_Config.fee"
    assert "__ns_Config" in target.reset(), "the namespace must be seeded"


def test_a_pointer_expression_nobody_can_name_is_a_gap():
    src = """
contract C {
    struct S { uint v; }
    function f(address a, address b, bool pick) external {
        S storage x = pick ? a : b;
        x.v = 1;
    }
}"""
    c = next(x for x in scan_source(src, "C.sol") if x.kind == "contract")
    _t, r = synthesize(c)
    assert "f" not in r.modelled_ops and "f" in r.unmodelled_ops


def test_the_pointer_branch_fails_closed_without_an_alias_table():
    """The AST walk reached this branch with ``aliases=None`` and raised."""
    unmodelled: list[str] = []
    wrote = _parse_simple(
        "S storage x = _cfg()", None, [], [], [], [], [], unmodelled,
        allow_locals=True, opaques={}, structs={"S": ("v",)}, local_types={},
        aliases=None, state_names=frozenset(),
        internal_names=frozenset({"_cfg"}))
    assert wrote is False, "a pointer with nowhere to record it is a gap"
    assert unmodelled == ["S storage x = _cfg()"]
