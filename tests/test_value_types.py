"""A user-defined value type conversion is the value it wraps.

`type Price is uint128;` declares a named wrapper over an elementary type, so
`Price.wrap(x)`/`Price.unwrap(x)` is the identity -- the value is the same bytes.
The model reads the conversion as its argument, and only when the tree declares
the type: a `Foo.wrap(x)` whose `Foo` is not declared stays a call.
"""

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

SOURCE = """
pragma solidity ^0.8.20;

type Price is uint128;

contract Priced {
    mapping(address => uint256) public balanceOf;
    uint256 public total;
    Price public stored;

    function _read(Price p) internal pure returns (uint256) {
        return uint256(Price.unwrap(p));
    }

    function scale(uint128 raw) external {
        Price p = Price.wrap(raw);
        uint256 v = _read(p);
        balanceOf[msg.sender] += v;
        total += v;
    }
}
"""


def _surfaces(text: str = SOURCE):
    return {surface.name: surface for surface in scan_source(text, "Priced.sol")}


def test_the_scanner_reads_the_declaration():
    assert _surfaces()["Priced"].value_types == ("Price",)


def test_a_declared_conversion_models():
    surfaces = _surfaces()
    target, report = synthesize(surfaces["Priced"], registry=surfaces)
    assert "scale" in report.modelled_ops
    assert any("value type" in note for note in report.notes)
    model = target.op_model("scale")
    assert model is not None and model.modelled


def test_the_conversion_is_the_value_and_not_an_external_call():
    """Declared: `p` is the argument. Undeclared: the model invents a call to
    `Price` and an opaque return, which is why the declaration has to be read."""
    surfaces = _surfaces()
    target, _report = synthesize(surfaces["Priced"], registry=surfaces)
    assigned = [e.value for e in target.op_model("scale").effects
                if e.kind == "assign" and e.target == "p"]
    assert assigned == [("id", "raw")]

    undeclared = _surfaces(SOURCE.replace("type Price is uint128;", ""))
    assert undeclared["Priced"].value_types == ()
    other, _ = synthesize(undeclared["Priced"], registry=undeclared)
    value = [e.value for e in other.op_model("scale").effects
             if e.kind == "assign" and e.target == "p"][0]
    assert "mcall" in repr(value) and "Price" in repr(value)
