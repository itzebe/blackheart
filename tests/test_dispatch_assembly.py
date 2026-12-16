"""A proxy dispatch assembly (delegatecall + forwarder) models as an opaque
delegatecall whose failure reverts -- never a no-op.
"""
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize


def test_a_delegatecall_forwarder_assembly_models():
    src = """contract P {
      struct TS { uint32 moduleId; address moduleImpl; }
      mapping(address => TS) public trustedSenders;
      function dispatch() external {
        uint32 moduleId = trustedSenders[msg.sender].moduleId;
        address moduleImpl = trustedSenders[msg.sender].moduleImpl;
        require(moduleId != 0, "x");
        assembly {
          let payloadSize := sub(calldatasize(), 4)
          calldatacopy(0, 4, payloadSize)
          mstore(payloadSize, shl(96, caller()))
          let result := delegatecall(gas(), moduleImpl, 0, add(payloadSize, 20), 0, 0)
          returndatacopy(0, 0, returndatasize())
          switch result
          case 0 { revert(0, returndatasize()) }
          default { return(0, returndatasize()) }
        }
      }
    }"""
    target, report = synthesize(scan_source(src, "P.sol")[0])
    assert report.unmodelled_statements == ()
    assert "dispatch" in report.modelled_ops
