"""The privacy-primitive models break on the vulnerable twin and hold on the control.

A ZK verifier, an FHE handle and a commit-reveal pair are only worth modelling if
the certifier actually breaks the state around them. These tests pin the three
properties that make the pairs trustworthy: the vulnerable side breaks, the
guarded side holds, and the witness is reachable by the unprivileged attacker.
"""

from __future__ import annotations

import pytest

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.invariants import registry

PAIRS = [
    ("zk-nullifier-reuse", "zk:nullifier-unique"),
    ("zk-proof-unbound", "zk:proof-binds-input"),
    ("fhe-acl-bypass", "fhe:acl-grant"),
    ("fhe-uninitialized-ciphertext", "fhe:ciphertext-initialised"),
    ("fhe-ciphertext-integrity", "fhe:ciphertext-integrity"),
    ("commit-reveal-mismatch", "commit-reveal:matches"),
]


@pytest.mark.parametrize("kind,invariant", PAIRS)
def test_the_vulnerable_twin_breaks(kind: str, invariant: str) -> None:
    cert = certify(registry.make_target(kind), CertifyConfig(max_depth=3))
    assert invariant in {v["invariant_id"] for v in cert.violations}


@pytest.mark.parametrize("kind,_invariant", PAIRS)
def test_the_guarded_twin_holds(kind: str, _invariant: str) -> None:
    cert = certify(registry.make_target(f"{kind}-guarded"), CertifyConfig(max_depth=3))
    assert not cert.violations, f"{kind}-guarded broke: {cert.violations}"


@pytest.mark.parametrize("kind,_invariant", PAIRS)
def test_the_witness_is_attacker_reachable(kind: str, _invariant: str) -> None:
    cert = certify(registry.make_target(kind), CertifyConfig(max_depth=3))
    assert cert.violations
    assert all(v["reachable_by_attacker"] for v in cert.violations)


def test_each_privacy_pair_is_registered() -> None:
    for kind, _invariant in PAIRS:
        assert registry.get_spec(kind)
        assert registry.get_spec(f"{kind}-guarded").guarded
        assert any(pair[0] == kind and pair[1] == f"{kind}-guarded"
                   for pair in registry.DIFFERENTIAL_PAIRS)
