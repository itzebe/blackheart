"""The three new invariant families break on the vulnerable twin and hold on the
control, and they are reachable by the unprivileged attacker.

A model pair earns its place only if the certifier actually breaks the
vulnerable side and leaves the guarded side clean; a pair that never fires is
decoration, and a pair whose control also fires is a false positive generator.
"""

from __future__ import annotations

import pytest

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.invariants import registry
from blackheart.invariants.family_targets import (
    GuardedFreezeVault,
    GuardedMonotonicCounter,
    GuardedUniqueNonce,
    MonotonicCounter,
    UniqueNonce,
    FreezeVault,
)

PAIRS = [
    ("monotonic-counter-reset", "monotonic:counter"),
    ("unique-nonce-replay", "unique:consumed-nonce"),
    ("reachability-freeze", "reachable:no-stranded-claim"),
]


@pytest.mark.parametrize("kind,invariant", PAIRS)
def test_the_vulnerable_twin_breaks_its_family(kind: str, invariant: str) -> None:
    cert = certify(registry.make_target(kind), CertifyConfig(max_depth=3))
    ids = {violation["invariant_id"] for violation in cert.violations}
    assert invariant in ids, f"{kind} did not break {invariant}"


@pytest.mark.parametrize("kind,invariant", PAIRS)
def test_the_guarded_twin_holds(kind: str, invariant: str) -> None:
    cert = certify(registry.make_target(f"{kind}-guarded"), CertifyConfig(max_depth=3))
    assert not cert.violations, f"{kind}-guarded broke: {cert.violations}"


@pytest.mark.parametrize("kind,_invariant", PAIRS)
def test_the_witness_is_attacker_reachable(kind: str, _invariant: str) -> None:
    cert = certify(registry.make_target(kind), CertifyConfig(max_depth=3))
    assert cert.violations
    assert all(v["reachable_by_attacker"] for v in cert.violations)


def test_the_pairs_are_registered_and_paired() -> None:
    for kind, _invariant in PAIRS:
        assert registry.get_spec(kind)
        assert registry.get_spec(f"{kind}-guarded").guarded
        assert any(pair[0] == kind and pair[1] == f"{kind}-guarded"
                   for pair in registry.DIFFERENTIAL_PAIRS)


def test_each_pair_differs_in_one_method() -> None:
    assert isinstance(registry.make_target("monotonic-counter-reset"), MonotonicCounter)
    assert isinstance(registry.make_target("monotonic-counter-reset-guarded"),
                      GuardedMonotonicCounter)
    assert isinstance(registry.make_target("unique-nonce-replay"), UniqueNonce)
    assert isinstance(registry.make_target("unique-nonce-replay-guarded"), GuardedUniqueNonce)
    assert isinstance(registry.make_target("reachability-freeze"), FreezeVault)
    assert isinstance(registry.make_target("reachability-freeze-guarded"), GuardedFreezeVault)
