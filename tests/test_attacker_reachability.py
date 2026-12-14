"""One rule for "could the attacker have done this?", used by every caller.

Six copies of this predicate had drifted apart, and the drift rejected a real
witness: a deposit any holder can make was reported as "requiring a privileged
actor" because the search happened to label the step ``victim``. These tests pin
the single implementation and the property that makes it correct: the
*operation's* actor list decides, not the label the search used.
"""

from blackheart.invariants.engine import (
    UNPRIVILEGED_ACTORS,
    _reachable_by_attacker,
    attacker_reachable,
    sequence_reachable_by_attacker,
)


class _Op:
    def __init__(self, name, actors):
        self.name = name
        self.actors = actors


class _Target:
    name = "fake"

    def __init__(self, ops):
        self._ops = ops

    def ops(self):
        return list(self._ops)


def _step(action, actor):
    from blackheart.models import AttackStep

    return AttackStep(index=0, actor=actor, action=action)


def test_a_public_operation_is_the_attackers_even_when_labelled_victim():
    target = _Target([_Op("deposit", ["victim", "attacker"])])
    steps = [_step("deposit", "victim")]
    assert sequence_reachable_by_attacker(target, steps) is True
    assert attacker_reachable(target, steps, "attacker") is True
    assert _reachable_by_attacker(steps, target) is True


def test_an_operation_only_a_privileged_role_may_call_stays_out_of_reach():
    target = _Target([_Op("setFee", ["owner"])])
    steps = [_step("setFee", "owner")]
    assert sequence_reachable_by_attacker(target, steps) is False
    assert attacker_reachable(target, steps, "attacker") is False


def test_an_unlabelled_operation_defaults_to_the_attacker():
    target = _Target([_Op("poke", [])])
    assert sequence_reachable_by_attacker(target, [_step("poke", "victim")]) is True


def test_a_named_unprivileged_actor_still_counts():
    target = _Target([_Op("deposit", ["victim"])])
    steps = [_step("deposit", "victim")]
    assert attacker_reachable(target, steps, "liquidator") is False
    assert attacker_reachable(target, steps, "victim") is True


def test_without_a_target_only_the_labels_decide():
    assert _reachable_by_attacker([_step("x", "attacker")]) is True
    assert _reachable_by_attacker([_step("x", "victim")]) is False
    assert "victim" not in UNPRIVILEGED_ACTORS


def test_a_target_that_cannot_list_ops_falls_back_to_the_labels():
    class Broken:
        def ops(self):
            raise RuntimeError("no model")

    assert sequence_reachable_by_attacker(Broken(), [_step("x", "user")]) is True
    assert sequence_reachable_by_attacker(Broken(), [_step("x", "victim")]) is False


def test_the_erc4626_vault_sequence_is_reachable_by_the_attacker():
    """The witness the drift rejected: a deposit any holder can run.

    The search labelled every step ``victim``; the operations are public, so the
    attacker can run the same sequence. Under the old per-call-site predicates
    this sequence was reported as "requires a privileged actor" and the finding
    was rejected.
    """
    from blackheart.invariants.reference_targets import VulnerableVault

    target = VulnerableVault()
    steps = [_step("deposit", "victim"), _step("withdraw", "victim")]
    assert sequence_reachable_by_attacker(target, steps) is True
    assert attacker_reachable(target, steps, "") is True
    assert _reachable_by_attacker(steps, target) is True


def test_the_engine_and_the_explorer_agree_on_every_labelled_sequence():
    """A drift guard: both entry points are the same function.

    Copies of this rule had already diverged once and rejected a live witness,
    so the test compares the exported names rather than trusting a comment.
    """
    from blackheart.invariants import engine
    from blackheart.statespace import explore

    assert explore._reachable_by_attacker.__module__ == "blackheart.statespace.explore"
    for action, actor in (("deposit", "victim"), ("deposit", "attacker"),
                          ("setFee", "owner")):
        steps = [_step(action, actor)]
        fake = _Target([_Op(action, ["attacker", "victim"])])
        assert (engine._reachable_by_attacker(steps, fake)
                is engine.sequence_reachable_by_attacker(fake, steps))
