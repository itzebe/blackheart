"""The independent verifier's fresh instance must be the *same* model.

A witness is re-run on ``fresh_instance()`` and a violation that does not
reproduce is refused. That check is only honest if the fresh instance is the
model that produced the witness: a field dropped at reconstruction makes the
re-run a *different, weaker* model, so a real violation is silently suppressed
(this is how the share-issuance witness on ``tests/fixtures/share_issuance``
was reported as ``CERTIFIED_LEAD``), or a control that is really broken reads as
clean.
"""

from __future__ import annotations

import pytest

from blackheart.ingest.protocol import ProtocolTarget
from blackheart.ingest.source_model import derive_model_target, source_authority
from blackheart.ingest.synthesize import SynthesizedTarget


def _sub_targets(target) -> list[SynthesizedTarget]:
    if isinstance(target, ProtocolTarget):
        return list(target.targets.values())
    return [target]


@pytest.mark.parametrize(
    "path",
    [
        "tests/fixtures/share_issuance",
        "tests/fixtures/share_price",
        "tests/fixtures/vault_accounting",
        "tests/fixtures/solvency",
        "tests/fixtures/timelock",
        "tests/fixtures/reserve",
    ],
)
def test_a_fresh_instance_resets_to_the_same_deployment_state(path):
    with source_authority():
        derived = derive_model_target(path)
    for target in _sub_targets(derived.target):
        assert target.fresh_instance().reset() == target.reset(), (
            f"{target.name}: the verifier's fresh instance is not the same "
            "deployment as the certified model"
        )


def test_a_fresh_instance_keeps_the_share_issuance_check():
    """The regression this file was written for: the flag was dropped."""
    with source_authority():
        derived = derive_model_target(
            "tests/fixtures/share_issuance", contract="VulnerableVault")
    target = derived.target.targets["VulnerableVault"]
    fresh = target.fresh_instance()
    assert "__zero_shares__" in fresh.reset()
    state = fresh.reset()
    fresh.step(state, "deposit", "attacker", {"assets": 1})
    fresh.step(state, "deposit", "attacker", {"assets": 1})
    broken = [
        inv.inv_id for inv in fresh.invariants()
        if inv.evaluate(fresh.snapshot(state)) is False
    ]
    assert broken == ["round-trip:share-issuance"]


def test_a_fresh_protocol_keeps_its_attack_surface():
    with source_authority():
        derived = derive_model_target("harnesses/adversarial")
    protocol = derived.target
    assert isinstance(protocol, ProtocolTarget)
    fresh = protocol.fresh_instance()
    assert fresh.roots == protocol.roots
    assert fresh.children == protocol.children
    assert fresh.reentrancy_limit == protocol.reentrancy_limit


def test_a_patched_clone_reproduces_its_own_patch():
    """A derived control's fresh instance must still be the patched model."""
    with source_authority():
        derived = derive_model_target(
            "tests/fixtures/solvency", contract="VulnerableBank")
    target = derived.target.targets["VulnerableBank"]
    patched = target.with_guard("withdraw", ("msg.sender == owner",), "owner")
    fresh = patched.fresh_instance()
    assert fresh._callables["withdraw"].guards == \
        patched._callables["withdraw"].guards
    assert fresh._callables["withdraw"].guards
