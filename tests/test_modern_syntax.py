"""Modern Solidity that used to be refused is now modelled honestly.

``abi.encode*`` calldata and a typed tuple return from a low-level call are
everywhere in 0.8 code. The model treats encoded bytes as a bounded input and
keeps the declared targets of a tuple return, so the surrounding operation is
modelled; an unresolved callee stays unmodelled rather than being assumed to
succeed.
"""

from __future__ import annotations

from blackheart.ingest import scan_source, synthesize


SOURCE = """
pragma solidity ^0.8.20;

contract Caller {
    function ping(address target) external {
        (bool ok,) = target.call(abi.encodeWithSignature("ping()"));
        require(ok);
    }

    function pingWithData(address target) external {
        (bool ok, bytes memory data) =
            target.call(abi.encodeWithSelector(bytes4(0x12345678), 1));
        require(ok);
    }
}
"""


def _target():
    contract = scan_source(SOURCE, "Caller.sol")[0]
    target, report = synthesize(contract)
    return target, report


def test_abi_encode_calldata_keeps_the_call_modelled():
    target, report = _target()
    assert report.modelled_ops == ("ping", "pingWithData")
    assert report.unmodelled_ops == ()
    assert report.unmodelled_statements == ()

    ping = target.op_model("ping")
    assert ping is not None and ping.modelled
    assert [(call.receiver, call.op) for call in ping.calls] == [("target", "call")]
    assert "__opaque_calldata" in ping.opaques


def test_typed_tuple_returns_keep_their_declared_targets():
    target, _ = _target()
    ping = target.op_model("ping")
    assert ping is not None
    assert ping.calls[0].assign_targets == ("ok",)

    with_data = target.op_model("pingWithData")
    assert with_data is not None
    assert with_data.calls[0].assign_targets == ("ok", "data")


def test_the_encoded_calldata_is_explored_by_the_target():
    target, _ = _target()
    ping = next(op for op in target.ops() if op.name == "ping")
    assert "__opaque_calldata" in ping.param_domain
    assert ping.param_domain["__opaque_calldata"]
