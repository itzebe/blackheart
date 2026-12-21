"""The mutation audit actually mutates a dataclass model, and a weak oracle is
reported rather than hidden.

The engine's targets are dataclasses. The mutation operators originally walked
only dicts and lists, so on a dataclass state every mutation was a silent no-op
and a ``SURVIVED`` result meant "the operator did not apply", not "the invariant
is weak" -- a clean-looking audit over a model that was never mutated. These pin
the fix: a mutation changes the state, every operator reports a status, and a
mutation no invariant catches is listed as a weak oracle.
"""

from __future__ import annotations

import pytest

from blackheart.assurance.mutation import (
    DEFAULT_MUTATIONS,
    MutantTarget,
    audit_mutations,
    zero_first,
)
from blackheart.invariants import registry

NEW_GUARDED = [
    "monotonic-counter-reset-guarded",
    "unique-nonce-replay-guarded",
    "reachability-freeze-guarded",
    "zk-nullifier-reuse-guarded",
    "zk-proof-unbound-guarded",
    "fhe-acl-bypass-guarded",
    "fhe-uninitialized-ciphertext-guarded",
    "fhe-ciphertext-integrity-guarded",
    "commit-reveal-mismatch-guarded",
]


def test_a_mutation_changes_a_dataclass_state() -> None:
    target = registry.make_target("monotonic-counter-reset-guarded")
    state = target.reset()
    before = target.snapshot(state)["counter"]
    zero_first(state)
    assert target.snapshot(state)["counter"] == 0
    assert before != 0


def test_a_mutant_applies_the_mutation_after_a_step() -> None:
    target = registry.make_target("monotonic-counter-reset-guarded")
    mutant = MutantTarget(target, DEFAULT_MUTATIONS[1])  # zero-first-numeric
    state = mutant.reset()
    mutant.step(state, "issue", "user", {})
    assert mutant.snapshot(state)["counter"] == 0


@pytest.mark.parametrize("kind", NEW_GUARDED)
def test_every_operator_reports_a_status_not_an_error(kind: str) -> None:
    audit = audit_mutations(registry.make_target(kind), max_depth=3)
    assert audit.findings, "the audit must run at least one operator"
    assert all(f.status in ("CAUGHT", "SURVIVED") for f in audit.findings), (
        f"{kind}: an operator failed to apply: "
        f"{[(f.mutation, f.status, f.reason) for f in audit.findings]}")


def test_a_weak_oracle_is_reported_not_hidden() -> None:
    audit = audit_mutations(
        registry.make_target("monotonic-counter-reset-guarded"), max_depth=3)
    # A monotone counter's invariant catches zeroing it; the audit must say so.
    caught = [f for f in audit.findings if f.status == "CAUGHT"]
    assert caught, "zeroing a monotone counter must be caught"
    # And anything it does not catch is exposed through ``weak``.
    assert {f.mutation for f in audit.weak} == {
        f.mutation for f in audit.findings if f.status == "SURVIVED"}
