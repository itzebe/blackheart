"""A branch on an external call return value is modelled, not refused.

This is the Resupply-B class: a keeper gates a path on ``vault.maxRedeem(pair)``.
The callee is not in the model, so the call's outcome becomes a bounded input and
both branches are explored. That is an over-approximation, not a proof, and the
report says so.
"""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

SOURCE = """
contract Keeper {
    uint256 public total;

    function bump(address vault, address pair) external {
        if (IVault(vault).maxRedeem(pair) == 0) {
            return;
        }
        total += 1;
    }
}
"""


def _model():
    contract = scan_source(SOURCE, "Keeper.sol")[0]
    target, report = synthesize(contract)
    return target, report, target.op_model("bump")


def test_the_branch_is_modelled_with_an_opaque_input():
    target, report, model = _model()
    assert model is not None
    assert model.modelled
    # The opaque is named for the call site: the receiver variable and the
    # operation, so two different receivers cannot share one input.
    assert model.opaques == ("__opaque_vault_maxRedeem",)
    assert "__opaque_vault_maxRedeem" in target.ops()[0].param_domain
    assert target.ops()[0].param_domain["__opaque_vault_maxRedeem"] == [0, 1, 10 ** 18]
    assert any("bounded input" in note for note in report.notes)


def test_both_outcomes_are_reachable():
    target, _report, model = _model()
    zero = target.reset()
    assert target.step(zero, "bump", "attacker", {
        "vault": "attacker", "pair": "victim", "__opaque_vault_maxRedeem": 0})
    assert zero["total"] == 0

    nonzero = target.reset()
    assert target.step(nonzero, "bump", "attacker", {
        "vault": "attacker", "pair": "victim", "__opaque_vault_maxRedeem": 1})
    assert nonzero["total"] == 1
