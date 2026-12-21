"""A composed target derives its invariants once per model shape.

The fuzz strategy asks for the invariant set on every execution. Derivation
walks each contract's operations (ether, token and reserve shapes), so an
unmemoised ``invariants()`` turned Curve's 285-operation stableswap composition
into a wall -- past seven minutes, no verdict. Memoising must not go stale: a
caller may append ``extra_invariants`` after the model is built, and the
declared invariant has to appear.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.ingest.source_model import derive_model_target
from blackheart.invariants.engine import InvariantSpec

_FIXTURE = Path(__file__).parent / "fixtures" / "solvency"


def _composed():
    return derive_model_target(str(_FIXTURE)).target


def test_the_invariant_set_is_derived_once(monkeypatch) -> None:
    target = _composed()
    calls = {"n": 0}
    original = target._derive_invariants

    def counted():
        calls["n"] += 1
        return original()

    monkeypatch.setattr(target, "_derive_invariants", counted)

    first = target.invariants()
    for _ in range(50):
        assert target.invariants() == first
    assert calls["n"] == 1


def test_the_returned_list_is_a_copy() -> None:
    target = _composed()
    first = target.invariants()
    first.clear()
    assert target.invariants(), "a caller mutated the cached set"


def test_a_declared_invariant_added_after_the_build_still_appears() -> None:
    target = _composed()
    before = {spec.inv_id for spec in target.invariants()}
    contract = next(iter(target.targets))

    target.extra_invariants.append((contract, InvariantSpec(
        "declared-after-build", "a caller declared this late",
        lambda state, _spec: False)))

    after = {spec.inv_id for spec in target.invariants()}
    assert f"{contract}:declared-after-build" in after
    assert after >= before
