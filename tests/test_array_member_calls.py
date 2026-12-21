"""An array's own members are never rewritten as a library extension.

``_rewrite_identifier_extension`` reads a plain identifier's declared type and
rewrites ``x.f(y)`` to ``f(x, y)`` when the receiver is an *elementary value* --
that is how ``using Lib for uint256`` reaches ``x.bump()``. The predicate split
the type on ``[``, so ``uint256[]`` read as ``uint256`` and an array's own
``push``/``pop`` were rewritten into ``push(arr, x)``: a statement no parser
accepts, so the array write -- and every function that made it -- became a
coverage gap. Ethos's ``ReverseAuction`` lost its whole pending-auction
accounting that way.
"""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

ARRAY_MEMBERS = """
pragma solidity 0.8.20;

library Lib {
    function bump(uint256 x) internal pure returns (uint256) { return x + 1; }
}

contract Store {
    using Lib for uint256;

    uint256[] public pending;
    mapping(uint256 => uint256) public indexOf;
    uint256 public total;

    function add(uint256 id) external {
        if (indexOf[id] == 0) {
            pending.push(id);
            indexOf[id] = pending.length;
        }
    }

    function remove(uint256 id) external {
        uint256 indexPlusOne = indexOf[id];
        if (indexPlusOne == 0) {
            return;
        }
        pending.pop();
        indexOf[id] = 0;
    }

    function bumpOne(uint256 x) external {
        total = x.bump();
    }
}
"""


def _synthesize(source: str, name: str):
    surfaces = {c.name: c for c in scan_source(source, f"{name}.sol")}
    return synthesize(surfaces[name], registry=surfaces)


def test_an_array_push_stays_a_push_effect():
    target, report = _synthesize(ARRAY_MEMBERS, "Store")
    assert report.unmodelled_statements == ()
    add = next(model for model in target.op_models() if model.name == "add")
    assert add.modelled
    assert any(e.kind == "push" and e.target == "pending" for e in add.effects)


def test_an_array_pop_stays_a_pop_effect():
    target, report = _synthesize(ARRAY_MEMBERS, "Store")
    assert report.unmodelled_statements == ()
    remove = next(model for model in target.op_models() if model.name == "remove")
    assert remove.modelled


def test_an_elementary_extension_is_still_rewritten():
    # The array guard must not narrow the rewrite it exists for: a method on a
    # *value* is a library function, so ``x.bump()`` is the bare call
    # ``bump(x)`` -- a call with no receiver, resolved against the merged
    # helper. Left as ``x.bump()`` it would be a member call on a ``uint256``,
    # which resolves to nothing.
    target, report = _synthesize(ARRAY_MEMBERS, "Store")
    assert report.unmodelled_statements == ()
    bump = next(model for model in target.op_models() if model.name == "bumpOne")
    assert bump.modelled
    calls = [c for c in bump.calls if c.op == "bump"]
    assert calls and calls[0].receiver == "" and calls[0].assign_to == "total"
    assert "bump" in target._helpers
