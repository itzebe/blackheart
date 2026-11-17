"""Mission 11 §3/§12: precise execution-failure classification.

These tests are offline: they drive the diagnosis from recorded execution
records and revert data, which is exactly what the live fork produces. The live
end-to-end proof (that the fork really returns these reasons) is in
``tests/test_intelligence_real_targets.py`` under the network gate.
"""

from __future__ import annotations

import pytest

from blackheart.exploitation.diagnosis import (
    EVM_REJECTED,
    EXECUTION_UNSUPPORTED,
    FALSIFYING_KINDS,
    HYPOTHESIS_FALSIFIED,
    NO_IMPACT,
    NON_EVIDENTIAL_KINDS,
    PRECONDITION_UNSATISFIED,
    STRATEGY_INVALID,
    TARGET_REVERTED,
    diagnose_attempt,
    diagnose_step,
)
from blackheart.statespace.runtime.evm import (
    decode_revert_reason,
    _revert_reason_from_error,
)


class _Rec:
    """A minimal ExecRecord-shaped object."""

    def __init__(self, operation, status, accepted, error=""):
        self.operation = operation
        self.status = status
        self.accepted = accepted
        self.error = error


# --------------------------------------------------------------------------- #
# Revert-reason decoding
# --------------------------------------------------------------------------- #

def _error_string(msg: str) -> str:
    """ABI-encode Error(string) the way a real revert does."""
    payload = msg.encode("utf-8")
    pad = (32 - len(payload) % 32) % 32
    body = (
        (32).to_bytes(32, "big")                       # offset to the string
        + len(payload).to_bytes(32, "big")             # its length
        + payload + b"\x00" * pad
    )
    return "0x08c379a0" + body.hex()


def test_decode_error_string_reason():
    data = _error_string("Not enough ETH in contract")
    assert decode_revert_reason(data) == "Not enough ETH in contract"


def test_decode_panic_arithmetic_underflow():
    # Panic(0x11) = arithmetic underflow/overflow
    data = "0x4e487b71" + (0x11).to_bytes(32, "big").hex()
    assert "arithmetic underflow or overflow" in decode_revert_reason(data)


def test_decode_custom_error_keeps_the_selector():
    # An unrecognised custom error must still be identifiable, not collapsed.
    reason = decode_revert_reason("0x49f4cf9c")
    assert reason == "custom error 0x49f4cf9c"


def test_decode_never_raises_on_garbage():
    for bad in ("", "0x", "0xzz", "0x08c379a0", None, "not hex"):
        assert isinstance(decode_revert_reason(bad), str)


def test_reason_from_rpc_error_prefers_data_then_message():
    err = {"code": 3, "message": "execution reverted: boom",
           "data": _error_string("boom")}
    assert _revert_reason_from_error(err) == "boom"
    # no data -> fall back to the message's reverted: suffix
    assert _revert_reason_from_error({"message": "execution reverted: nope"}) == "nope"


# --------------------------------------------------------------------------- #
# Per-step classification: the eight kinds
# --------------------------------------------------------------------------- #

def test_accepted_step_is_no_impact_not_a_failure():
    d = diagnose_step(_Rec("submit", "ok", True))
    assert d.kind == NO_IMPACT
    assert d.kind not in FALSIFYING_KINDS


def test_ownership_precondition_is_recognised():
    d = diagnose_step(_Rec("acceptOwnership", "reverted", False,
                           "You must be nominated before you can accept ownership"))
    assert d.kind == PRECONDITION_UNSATISFIED
    assert d.precondition == "access control"


def test_balance_precondition_is_recognised():
    d = diagnose_step(_Rec("transfer", "reverted", False,
                           "ERC20: transfer amount exceeds balance"))
    assert d.kind == PRECONDITION_UNSATISFIED
    assert d.precondition == "balance/allowance"


def test_not_enough_eth_is_a_precondition_not_a_refutation():
    d = diagnose_step(_Rec("depositEther", "reverted", False,
                           "Not enough ETH in contract"))
    assert d.kind == PRECONDITION_UNSATISFIED
    assert d.kind not in FALSIFYING_KINDS


def test_unbound_parameter_is_an_execution_unsupported():
    d = diagnose_step(_Rec("depositEther", "error", False,
                           "operation param 'max_deposits' was not supplied"))
    assert d.kind == EXECUTION_UNSUPPORTED


def test_undeployed_reference_is_execution_unsupported():
    d = diagnose_step(_Rec("swap", "error", False,
                           "reference to undeployed contract 'vault'"))
    assert d.kind == EXECUTION_UNSUPPORTED


def test_timeout_is_evm_rejected():
    d = diagnose_step(_Rec("submit", "timeout", False, ""))
    assert d.kind == EVM_REJECTED


def test_unmatched_revert_is_target_reverted_not_a_precondition():
    # We must not claim to know an unrecognised revert was a precondition.
    d = diagnose_step(_Rec("frobnicate", "reverted", False, "custom error 0xdeadbeef"))
    assert d.kind == TARGET_REVERTED
    assert d.kind in NON_EVIDENTIAL_KINDS


# --------------------------------------------------------------------------- #
# Whole-attempt classification
# --------------------------------------------------------------------------- #

def test_attempt_with_a_blocked_step_is_not_evidential():
    trace = [
        _Rec("submit", "ok", True).__dict__,
        _Rec("depositEther", "reverted", False, "Not enough ETH in contract").__dict__,
    ]
    d = diagnose_attempt(trace, model_complete=True, needs_precondition=False,
                         sequences_tried=2)
    assert d.kind == PRECONDITION_UNSATISFIED
    assert d.evidential is False


def test_attempt_that_ran_cleanly_is_invalid_hypothesis():
    trace = [_Rec("submit", "ok", True).__dict__, _Rec("transfer", "ok", True).__dict__]
    d = diagnose_attempt(trace, model_complete=True, needs_precondition=False,
                         sequences_tried=2)
    assert d.kind == STRATEGY_INVALID
    assert d.evidential is True


def test_incomplete_model_is_not_an_invalid_hypothesis():
    trace = [_Rec("submit", "ok", True).__dict__]
    d = diagnose_attempt(trace, model_complete=False, needs_precondition=False,
                         sequences_tried=1)
    assert d.evidential is False
    assert d.kind == EXECUTION_UNSUPPORTED


def test_violation_is_not_a_failure():
    d = diagnose_attempt([], model_complete=True, needs_precondition=False,
                         sequences_tried=1, violated=True)
    assert d.kind == HYPOTHESIS_FALSIFIED


def test_the_two_vocabularies_agree_on_evidentiality():
    """The coarse kind and the fine diagnosis must not disagree about whether an
    attempt is evidence against the hypothesis."""
    from blackheart.exploitation.loop import (
        EXECUTION_LIMITATION,
        INVALID_HYPOTHESIS,
        _coarse_kind_for,
    )
    # a clean run -> invalid hypothesis is evidential
    assert _coarse_kind_for(STRATEGY_INVALID) == INVALID_HYPOTHESIS
    # a blocked run -> never evidential
    assert _coarse_kind_for(PRECONDITION_UNSATISFIED) != INVALID_HYPOTHESIS
    assert _coarse_kind_for(TARGET_REVERTED) == EXECUTION_LIMITATION


@pytest.mark.parametrize("reason", [
    "paused", "cooldown not elapsed", "zero amount", "exceeds max deposit",
    "already initialized", "only owner",
])
def test_more_precondition_wordings_are_matched(reason):
    d = diagnose_step(_Rec("op", "reverted", False, reason))
    assert d.kind == PRECONDITION_UNSATISFIED


# --------------------------------------------------------------------------- #
# Decoded custom errors (the fix for the misclassification)
# --------------------------------------------------------------------------- #

def test_decode_custom_error_uses_supplied_name_table():
    # With the target's own error table, a bare selector resolves to the error
    # name -- the difference between "unknown revert" and "access control".
    errors = {"0x559bf54c": "NotTimelockOrOperator()"}
    assert decode_revert_reason("0x559bf54c", errors) == "custom error NotTimelockOrOperator()"


def test_decode_custom_error_without_table_is_still_opaque():
    assert decode_revert_reason("0x559bf54c") == "custom error 0x559bf54c"


def test_rpc_error_carries_the_error_table_through():
    err = {"code": 3, "message": "execution reverted", "data": "0x559bf54c"}
    errors = {"0x559bf54c": "NotTimelockOrOperator()"}
    assert _revert_reason_from_error(err, errors) == "custom error NotTimelockOrOperator()"


@pytest.mark.parametrize("name,label", [
    ("NotTimelockOrOperator()", "access control"),
    ("NotAllowedLiquidator()", "access control"),
    ("NotEtherRouterOrRedemptionQueue()", "access control"),
    ("AddressIsNotTimelock(address,address)", "access control"),
    ("SenderMustBeOwner()", "access control"),
    ("InsufficientEth(uint120,uint120)", "balance/allowance"),
    ("ExceedsMaxFrxEthPerNFT()", "amount limit"),
    ("CannotRedeemZero()", "amount limit"),
    ("NotMatureYet(uint256,uint64)", "timing"),
    ("PubKeyAlreadyFinalized()", "state gate"),
])
def test_decoded_custom_error_name_is_classified(name, label):
    d = diagnose_step(_Rec("op", "reverted", False, f"custom error {name}"))
    assert d.kind == PRECONDITION_UNSATISFIED
    assert d.precondition == label


def test_access_control_revert_is_a_precondition_not_a_logic_revert():
    """The exact defect this mission found: an unprivileged caller blocked by the
    timelock guard must NOT be classified as a generic logic revert (which starves
    the recovery/adaptation machinery)."""
    d = diagnose_step(_Rec("sweepEther", "reverted", False,
                           "custom error NotTimelockOrOperator()"))
    assert d.kind == PRECONDITION_UNSATISFIED
    assert d.kind != TARGET_REVERTED
    assert d.kind in NON_EVIDENTIAL_KINDS


def test_unrecognised_custom_error_name_is_not_guessed():
    # A decoded name that matches no category must not be forced into one.
    d = diagnose_step(_Rec("op", "reverted", False, "custom error SomeOpaqueThing()"))
    assert d.kind == TARGET_REVERTED
