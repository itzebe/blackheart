"""A callback nested one hop deeper than the operation is still reachable.

``withdraw`` -> ``_pay`` (internal helper) -> ``payer.payOut`` (a linked
contract) -> ``_recipient.call`` (the actor). A same-contract scan of
``withdraw`` sees no ``msg.sender.call`` and would offer no re-entry, hiding the
bug. The candidate scan must follow internal helpers *and* linked calls, and the
actor's callback choice must be carried into the helper and the callee frame.
"""

from __future__ import annotations

from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source

SOURCE = """contract Payer {
    function payOut(address _recipient, uint256 _amount) public {
        _recipient.call.value(_amount)("");
    }
}

contract Bank {
    Payer public payer;
    mapping(address => uint256) public balances;

    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount);
        _pay(msg.sender, amount);
        balances[msg.sender] -= amount;
    }

    function _pay(address who, uint256 amount) internal {
        payer.payOut(who, amount);
    }
}
"""


def _target():
    surfaces = {c.name: c for c in scan_source(SOURCE, "Bank.sol")}
    target, _report = build_protocol(
        surfaces, infer_links=True, roots=("Bank", "Payer"))
    return target


def test_a_callback_through_a_helper_and_a_link_is_offered_as_a_reentry():
    target = _target()
    # The link is what makes ``payer.payOut`` resolvable; without it the
    # callback lives in a contract the scan never reaches.
    assert any(l.caller == "Bank" and l.caller_op == "withdraw"
               and l.callee == "Payer" and l.callee_op == "payOut"
               for l in target.links)
    candidates = target._reentry_candidates("Bank", "withdraw")
    assert "Bank.withdraw" in candidates


def test_the_actor_callback_choice_reaches_the_nested_callee_frame():
    target = _target()
    target.seed = {
        "Bank": {"payer": "Payer", "balances": {"attacker": 100},
                 "__balance__": 10**18},
        "Payer": {"__balance__": 10**18},
    }
    state = target.reset()
    target.step(state, "Bank.withdraw", "attacker",
                {"amount": 100, "__reenter__": "Bank.withdraw"})
    # Without the helper+link follow the callback was an *unresolved receiver*:
    # ``_recipient`` lived in a contract the withdraw scan never reached. Now the
    # callback is reached and the re-entry runs -- it recurses into
    # ``Payer.payOut`` again, and only the depth bound ends it. The bound is
    # reported, never hidden.
    reasons = " ".join(target.unmodelled_calls)
    assert "unresolved receiver _recipient.call" not in reasons
    assert "depth limit at Payer.payOut" in reasons

