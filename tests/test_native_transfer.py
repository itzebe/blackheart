"""A native ``transfer`` is a payment; a token ``transfer`` is an external call.

Arity is what tells them apart. ``payable(x).transfer(amount)`` takes one
argument and moves ether, while ``token.transfer(to, amount)`` takes two and moves
tokens. Treating the first as an unresolved external call marked every contract
that pays out with ``transfer`` incomplete, and left the payout out of the ether
ledger entirely -- so a ``claim()`` that pays but never zeroes its reward looked
solvent.
"""

from blackheart.ingest.model_coverage import coverage_for_contract
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize
from blackheart.models import AttackStep
from blackheart.toolchain.enforce import self_test_authority
from blackheart.value import analyse

SOURCE = """
contract Payer {
    address public owner;
    mapping(address => uint256) public rewards;

    constructor() { owner = msg.sender; }

    function deposit() external payable { rewards[msg.sender] += msg.value; }

    function sweep() external { payable(owner).transfer(address(this).balance); }

    function claim() external { payable(msg.sender).transfer(rewards[msg.sender]); }

    function payToken(address token) external { token.transfer(owner, 1); }

    receive() external payable {}
}
"""


def _surfaces() -> dict:
    return {c.name: c for c in scan_source(SOURCE, "Payer.sol")}


def _target():
    surfaces = _surfaces()
    with self_test_authority("test"):
        return build_protocol(surfaces, infer_links=True, roots=("Payer",))[0]


def test_a_native_transfer_moves_ether_and_is_not_a_gap():
    target = _target()
    state = target.reset()
    target.step(state, "Payer.deposit", "attacker", {"__value__": 2})
    target.step(state, "Payer.sweep", "attacker", {})
    sub = state["Payer"]
    assert sub["__balance__"] == 0, sub
    # ``owner`` holds ``"admin"``, so the payment is credited to that address.
    assert sub["__ether__"].get("admin") == 2, sub
    assert sub["__ether__"].get("attacker") == -2, sub

    coverage = coverage_for_contract(_surfaces()["Payer"], synthesize(_surfaces()["Payer"]),
                                     target.targets["Payer"], tree=_surfaces())
    gaps = [g for g in coverage.gaps if g.get("callee_op") == "transfer"]
    assert not [g for g in gaps if g.get("callee") == "owner"], gaps


def test_a_token_transfer_stays_an_external_call():
    target = _target()
    coverage = coverage_for_contract(_surfaces()["Payer"], synthesize(_surfaces()["Payer"]),
                                     target.targets["Payer"], tree=_surfaces())
    token = [g for g in coverage.gaps
             if g.get("callee_op") == "transfer" and g.get("callee") == "token"]
    assert token, coverage.gaps


def test_a_claim_that_never_zeroes_its_reward_is_insolvent_after_one_claim():
    target = _target()
    assert "Payer:ether:solvency:rewards" in {inv.inv_id for inv in target.invariants()}
    steps = [
        AttackStep(0, "attacker", "Payer.deposit", {"__value__": 1}),
        AttackStep(1, "attacker", "Payer.claim", {}),
    ]
    account = analyse(target, steps, "Payer:ether:solvency:rewards")
    assert account.unbacked_liability == 1, account.to_dict()
