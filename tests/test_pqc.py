"""Acceptance bar for the post-quantum misuse models and the WOTS+ demo."""

from __future__ import annotations

import hashlib

import pytest

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.registry import make_target
from blackheart.pqc import WOTSError, WotsKeyPair, forge_from_reuse, sign, verify
from blackheart.toolchain.enforce import self_test_authority


def _digest(text: str) -> bytes:
    return hashlib.sha256(text.encode()).digest()


def test_a_signature_verifies_under_its_own_digest_only():
    key = WotsKeyPair.generate()
    signature = sign(key, _digest("one"))
    assert verify(key.public, _digest("one"), signature)
    assert not verify(key.public, _digest("two"), signature)


def test_one_signature_does_not_forge_a_lower_digest():
    """The disclosed window is upward only: a single signature reveals points at
    or after its own digits, never before them."""
    key = WotsKeyPair.generate()
    digest = _digest("one")
    signature = sign(key, digest)
    lower = bytes(b - 1 if b % 16 else b for b in digest[:8]) + digest[8:]
    with pytest.raises(WOTSError):
        forge_from_reuse(key.public, (signature, digest), (signature, digest), lower)


def test_two_signatures_on_one_key_forge_a_third_message():
    """The XMSS/LMS failure mode: one-time key reuse is a universal forgery."""
    key = WotsKeyPair.generate()
    first, second = _digest("message one"), _digest("message two")
    sig_a, sig_b = sign(key, first), sign(key, second)

    target = bytes(max(a, b) for a, b in zip(first[:8], second[:8])) + first[8:]
    forged = forge_from_reuse(key.public, (sig_a, first), (sig_b, second), target)

    assert verify(key.public, target, forged)
    assert not verify(key.public, first, forged)


@pytest.mark.parametrize("name,expected", [
    ("xmss-ots-reuse", "DETECTED"),
    ("xmss-restart-reuse", "DETECTED"),
    ("pq-hybrid-downgrade", "DETECTED"),
    ("pq-key-rotation-replay", "DETECTED"),
    ("pq-legacy-key-claim", "DETECTED"),
    ("pq-verifier-domain", "DETECTED"),
])
def test_pq_target_breaks_and_its_guarded_twin_holds(name, expected):
    with self_test_authority("repository self-test"):
        vuln = StatefulFuzzer(make_target(name),
                              FuzzConfig(runs=10, steps_per_run=8, seed=0)).run()
        guard = StatefulFuzzer(make_target(name + "-guarded"),
                               FuzzConfig(runs=10, steps_per_run=8, seed=0)).run()
    assert any(f.reachable_by_attacker for f in vuln.failures), expected
    assert not guard.failures, f"{name}-guarded must hold"


# --------------------------------------------------------------------------- #
# Migration code: each pair must differ in exactly the one control it names.
# --------------------------------------------------------------------------- #

def _drive(target, ops):
    """Apply (op, actor, params) tuples to a fresh state, returning it."""
    state = target.reset()
    for op, actor, params in ops:
        target.step(state, op, actor, params)
    return state


def test_rotation_replay_needs_a_retired_key_and_the_guard_refuses_it():
    from blackheart.invariants.pq_targets import (
        RotationReplay,
        RotationReplayGuarded,
    )

    sequence = [("sign", "owner", {"message": 1}),
                ("rotate", "owner", {}),
                ("submit", "attacker", {})]
    assert _drive(RotationReplay(), sequence).accepted_retired == 1
    assert _drive(RotationReplayGuarded(), sequence).accepted_retired == 0


def test_a_legacy_claim_without_authorization_binds_the_attackers_key():
    from blackheart.invariants.pq_targets import LegacyKeyClaim, LegacyKeyClaimGuarded

    sequence = [("claim_unproven", "attacker", {}),
                ("authenticate", "attacker", {})]
    vuln = _drive(LegacyKeyClaim(), sequence)
    assert vuln.pq_of["owner"] == "attacker-key"
    assert vuln.authed_unproven == 1
    guard = _drive(LegacyKeyClaimGuarded(), sequence)
    assert "owner" not in guard.pq_of
    assert guard.authed_unproven == 0


def test_a_signature_does_not_verify_in_another_domain_or_algorithm():
    from blackheart.invariants.pq_targets import (
        VerifierDomainConfusion,
        VerifierDomainConfusionGuarded,
    )

    signed = ("sign", "owner", {"domain": "session", "alg": "ecdsa"})
    replay = ("verify", "attacker", {"domain": "account", "alg": "ml-dsa"})
    assert _drive(VerifierDomainConfusion(), [signed, replay]).wrong_domain == 1
    assert _drive(VerifierDomainConfusionGuarded(), [signed, replay]).wrong_domain == 0
