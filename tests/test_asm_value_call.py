"""A value-carrying call written in assembly is a payment, not a blank wall.

``SafeCall``, OZ's ``Address.sendValue`` and most TransferHelper libraries send
ether through ``s := call(gas(), target, value, ...)``. The model could not read
the block, so a library that paid out was unmodelled and every caller that paid
through it was unmodelled with it -- on the OP Stack portal that kept the whole
withdrawal path out of the model.

Two shapes are modelled: the bare call, and the call behind
``if iszero(<flag>) { ... revert ... }`` (``SafeCall.callWithMinGas``). The guard
is kept as a conditional revert, never dropped, and any other stateful opcode in
the block still refuses it, so an ``sstore`` can never pass as this idiom.
"""

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import interpret, synthesize

SEND_LIBRARY = """
library Send {
    function send(address _target, uint256 _value) internal returns (bool) {
        bool _success;
        assembly { _success := call(gas(), _target, _value, 0, 0, 0, 0) }
        return _success;
    }
}
"""

GUARDED_LIBRARY = """
library Send {
    function send(address _target, uint256 _value) internal returns (bool) {
        bool _success;
        bool _hasGas = gasleft() > 40_000;
        assembly {
            if iszero(_hasGas) { mstore(0, 0x08c379a0) revert(28, 100) }
            _success := call(gas(), _target, _value, 0, 0, 0, 0)
        }
        return _success;
    }
}
"""

VAULT = """
contract Vault {
    mapping(address => uint256) public bal;
    function deposit() external payable { bal[msg.sender] += msg.value; }
    function pay(address payable to) external {
        uint256 a = bal[msg.sender];
        bal[msg.sender] = 0;
        bool ok = Send.send(to, a);
        require(ok);
    }
}
"""


def _surfaces(source: str) -> dict:
    return {surface.name: surface for surface in scan_source(source, "T.sol")}


def _helper_model(source: str, library: str, name: str):
    surfaces = _surfaces(source)
    function = [f for f in surfaces[library].functions if f.name == name][0]
    return interpret(function, "owner", frozenset(), None, frozenset(), frozenset())


def test_a_library_that_sends_ether_in_assembly_is_modelled() -> None:
    surfaces = _surfaces(SEND_LIBRARY + VAULT)
    target, report = synthesize(surfaces["Vault"], registry=surfaces,
                                constants=surfaces)

    assert "pay" in report.modelled_ops
    assert not report.unmodelled_statements
    pay = {model.name: model for model in target.op_models()}["pay"]
    assert any(call.op == "send" for call in pay.calls)
    assert ("assign", "bal") in [(effect.kind, effect.target)
                                 for effect in pay.effects]


def test_the_call_carries_the_value_it_sends() -> None:
    """The payout is a value movement, not an unresolved external edge."""
    model = _helper_model(SEND_LIBRARY, "Send", "send")

    assert model.modelled, model.unmodelled
    assert [call.op for call in model.calls] == ["call"]
    assert [call.value for call in model.calls] == [("id", "_value")]
    assert [call.receiver_expr for call in model.calls] == [("id", "_target")]


def test_the_min_gas_guard_is_kept_as_a_conditional_revert() -> None:
    """``if iszero(hasGas) { revert }`` must not be dropped: it refuses a payout."""
    model = _helper_model(GUARDED_LIBRARY, "Send", "send")

    assert model.modelled, model.unmodelled
    reverts = [effect for effect in model.effects if effect.kind == "revert"]
    assert reverts, model.effects
    assert reverts[0].value == ("bin", "==", ("id", "_hasGas"), ("num", 0))
    assert [call.value for call in model.calls] == [("id", "_value")]


def test_the_guarded_form_models_end_to_end() -> None:
    surfaces = _surfaces(GUARDED_LIBRARY + VAULT)
    _target, report = synthesize(surfaces["Vault"], registry=surfaces,
                                 constants=surfaces)

    assert "pay" in report.modelled_ops


def test_a_state_write_in_the_block_still_refuses_it() -> None:
    """An ``sstore`` beside the call is not this idiom, and must not be inert."""
    source = """
    library Bad {
        function send(address _target, uint256 _value) internal returns (bool) {
            bool _success;
            assembly {
                sstore(0, 1)
                _success := call(gas(), _target, _value, 0, 0, 0, 0)
            }
            return _success;
        }
    }
    contract Vault {
        mapping(address => uint256) public bal;
        function pay(address payable to) external {
            bool ok = Bad.send(to, 1);
            require(ok);
        }
    }
    """
    surfaces = _surfaces(source)
    _target, report = synthesize(surfaces["Vault"], registry=surfaces,
                                 constants=surfaces)

    assert "pay" in report.unmodelled_ops


def test_a_switch_in_the_block_still_refuses_it() -> None:
    """The returndata ``switch`` is a different idiom and is not silently eaten."""
    source = """
    library Bad {
        function send(address _target, uint256 _value) internal returns (bool) {
            bool _success;
            assembly {
                switch _value
                case 0 { _success := 0 }
                default { _success := call(gas(), _target, _value, 0, 0, 0, 0) }
            }
            return _success;
        }
    }
    contract Vault {
        mapping(address => uint256) public bal;
        function pay(address payable to) external {
            bool ok = Bad.send(to, 1);
            require(ok);
        }
    }
    """
    surfaces = _surfaces(source)
    _target, report = synthesize(surfaces["Vault"], registry=surfaces,
                                 constants=surfaces)

    assert "pay" in report.unmodelled_ops
