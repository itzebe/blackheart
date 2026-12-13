"""A comment is whitespace; a cast receiver is the parameter it wraps."""

from __future__ import annotations

from types import SimpleNamespace

from blackheart.ingest.callgraph import infer_calls
from blackheart.ingest.protocol import _may_call_actor
from blackheart.ingest.solidity import scan_source

SRC = """
contract A {
    uint public total;
    function f(uint x) external {
        // the challenge authors added as a safety check.
        if (x > 0) { total = x; }
    }
}
"""


def test_a_comment_before_an_if_does_not_create_a_call_edge():
    cs = {c.name: c for c in scan_source(SRC, "A.sol") if c.kind == "contract"}
    g = infer_calls(cs)
    assert not any(u.get("callee") == "check" for u in g.unresolved)
    assert not any(e.callee == "check" for e in g.edges)


def test_a_call_to_a_cast_parameter_is_a_callback():
    call = SimpleNamespace(receiver="IFlasher(receiver)")
    model = SimpleNamespace(params=("receiver",))
    assert _may_call_actor(call, model=model)
    assert _may_call_actor(call, params={"receiver": "attacker"}, actor="attacker")
