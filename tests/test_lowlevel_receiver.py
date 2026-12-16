"""A low-level call to an address produced by a call models (an opaque target).

``address(Iface(address(cToken.comptroller()))).call(...)`` sends to an address
the model cannot name -- ``cToken.comptroller()`` is a call. A low-level call's
outcome is opaque anyway, so the target is a bounded declared input, not a gap.
A *high-level* call still needs a name and stays a gap.
"""
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize


def test_a_low_level_call_to_a_call_produced_address_models():
    src = """contract D {
      interface IC { function comptroller() external view returns (address); }
      interface IL { }
      function f(IC cToken) public returns (uint) {
        (bool ok, bytes memory data) = address(IL(address(cToken.comptroller()))).call(abi.encodePacked(bytes4(0x01), abi.encode(address(cToken))));
        return ok ? 1 : 0;
      }
    }"""
    target, report = synthesize(scan_source(src, "D.sol")[0])
    assert report.unmodelled_statements == ()
    assert "f" in report.modelled_ops
