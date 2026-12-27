"""A struct storage pointer to a named state var is an alias, not a gap."""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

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
