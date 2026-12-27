"""The delegator fallback's forward-the-result assembly models as a conditional revert.

Compound's ``CErc20Delegator`` / ``GovernorBravoDelegator`` / ``Unitroller`` end
their ``fallback`` with ``switch success case 0 { revert } default { return }``.
That is ``revert if !success`` -- a failed delegatecall must fail the operation --
never a no-op, which would let the fallback return after a failed call.
"""
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

_FALLBACK = """contract D {{
  address public implementation;
  fallback() external payable {{
    (bool success, ) = implementation.delegatecall(msg.data);
    assembly {{
      {body}
    }}
  }}
}}"""


def _model(body):
    target, report = synthesize(scan_source(_FALLBACK.format(body=body), "D.sol")[0])
    return target, report


def test_the_delegator_fallback_forwarder_models():
    target, report = _model(
        "let free_mem_ptr := mload(0x40)\n"
        "returndatacopy(free_mem_ptr, 0, returndatasize())\n"
        "switch success\n"
        "case 0 { revert(free_mem_ptr, returndatasize()) }\n"
        "default { return(free_mem_ptr, returndatasize()) }")
    assert report.unmodelled_statements == ()
    assert "fallback" in report.modelled_ops


def test_the_forwarder_reverts_when_the_delegatecall_fails():
    target, report = _model(
        "switch success\ncase 0 { revert(0, 0) }\ndefault { return(0, 0) }")
    assert report.unmodelled_statements == ()
    fallback = target._op_models["fallback"]
    assert any(effect.kind == "revert" for effect in fallback.effects)


def test_an_assembly_with_a_stateful_opcode_still_refuses():
    target, report = _model(
        "sstore(0, 1)\nswitch success\ncase 0 { revert(0, 0) }\ndefault { return(0, 0) }")
    assert report.unmodelled_statements  # a literal-slot sstore is not the idiom


def test_the_if_eq_forwarder_models_and_resolves_its_caller():
    # The other spelling (Compound's ``delegateTo``): ``if eq(success, 0) { revert }``
    # then return the data. Modelling it lets ``return delegateTo(...)`` resolve.
    src = """contract D {
      address public implementation;
      function delegateTo(address callee, bytes memory data) internal returns (bytes memory) {
        (bool success, bytes memory returnData) = callee.delegatecall(data);
        assembly { if eq(success, 0) { revert(add(returnData, 0x20), returndatasize()) } }
        return returnData;
      }
      function go(bytes memory data) public returns (bytes memory) {
        return delegateTo(implementation, data);
      }
    }"""
    target, report = synthesize(scan_source(src, "D.sol")[0])
    assert report.unmodelled_statements == ()
    assert "go" in report.modelled_ops
