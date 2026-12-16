"""``(status) = abi.decode(result, (T))`` models: a named return decoded from
caller-chosen bytes. A declared struct binds every field as a declared input.
"""
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize


def test_a_single_target_abi_decode_binds_the_struct():
    src = """contract E {
      struct LiquidityStatus { uint borrowed; uint supply; }
      function liquidity(address account) external returns (LiquidityStatus memory status) {
        bytes memory result = abi.encode(account);
        (status) = abi.decode(result, (LiquidityStatus));
      }
    }"""
    target, report = synthesize(scan_source(src, "E.sol")[0])
    assert report.unmodelled_statements == ()
    assert "liquidity" in report.modelled_ops


def test_a_single_target_scalar_decode_binds_a_declared_input():
    src = """contract E {
      function f() external returns (uint x) {
        bytes memory result = hex"00";
        (x) = abi.decode(result, (uint));
      }
    }"""
    target, report = synthesize(scan_source(src, "E.sol")[0])
    assert report.unmodelled_statements == ()
