"""A factory child of the *same* contract type runs the child, not the parent.

``__new__T`` is a factory's product whose address the model cannot compute. When
the composition carries a created instance of that type (``T#2``), the symbolic
name must resolve to **that instance** -- it has the constructor's state, and
running the parent ``T`` would double the parent's ledger. Before this, a
same-type factory child (``__new__DAO`` -> ``DAO``) silently ran the parent, the
worst kind of model defect: a clean result over the wrong code.
"""

from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source

SRC = """
contract Reg { uint public x; constructor(uint v) { x = v; } function ping() public {} }
contract RegFactory { function make() public returns (Reg) { return new Reg(7); } }
"""


def _protocol():
    surfaces = {c.name: c for c in scan_source(SRC, "Reg.sol")}
    protocol, _ = build_protocol(surfaces, roots=("Reg", "RegFactory"),
                                 infer_links=True)
    return protocol


def test_a_factory_child_of_the_same_type_resolves_to_the_child_not_the_parent():
    protocol = _protocol()
    assert "Reg" in protocol.targets and "Reg#2" in protocol.targets
    sub = protocol.reset()["Reg"]
    sub["child"] = "__new__Reg"
    assert protocol._receiver_from_state(
        "Reg", "child", sub, "attacker", {}, {}) == ("Reg#2",)


def test_the_child_instance_carries_its_constructor_state():
    protocol = _protocol()
    state = protocol.reset()
    # The parent is unseeded; the created child carries ``new Reg(7)``.
    assert state["Reg"].get("x") == 0
    assert state["Reg#2"].get("x") == 7


def test_an_unknown_created_type_stays_unresolved():
    protocol = _protocol()
    sub = protocol.reset()["Reg"]
    sub["child"] = "__new__Unknown"
    assert protocol._receiver_from_state(
        "Reg", "child", sub, "attacker", {}, {}) == ()
