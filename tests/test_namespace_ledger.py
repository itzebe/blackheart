"""A ledger kept inside a struct: derive the relation, write one slot, chain once.

Three defects, each found on real code, each pinned here:

* Euler's ``EToken`` keeps its deposits in a namespaced ``AssetStorage`` struct,
  so the state names the conservation pairing reads are one level down and the
  model derived **no** property -- it read the code, reported a complete model,
  and returned a clean run over a defect it could execute. The benchmark case
  also seeded ``eTokenLookup``, a lookup table its operations never read.
* A scalar member of such a struct was written to a flat ``__ns_X.member`` key
  while the seed, the invariant and every reader used ``state["__ns_X"]["member"]``
  -- one slot in two spellings -- and a nested write through the flat spelling
  created a third container (``state["ledger"]``) that no read consulted.
* ``a = b = expr`` was applied once per target, re-evaluating ``expr`` and
  re-reading what the first assignment had just moved: Euler's
  ``assetStorage.reserveBalance = assetCache.reserveBalance =
  encodeSmallAmount(assetCache.reserveBalance + amount)`` credited a 100-unit
  donation as 200.
"""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from blackheart.benchmark.corpus import case_invariants, load_manifest
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.source_model import derive_model_target
from blackheart.ingest.synthesize import apply_seed, synthesize

FIXTURE = Path(__file__).parent / "fixtures" / "namespace_ledger"
LEDGER_ID = "conservation:ledger.users.balance-ledger.total"
EULER = Path("benchmarks/historical/vendor/euler-2023-donation/contracts")


def _spec(target, suffix: str = LEDGER_ID):
    for inv in target.invariants():
        if inv.inv_id.endswith(suffix):
            return inv
    raise AssertionError(f"no invariant ending {suffix!r}: "
                         f"{[i.inv_id for i in target.invariants()]}")


def _apply(target, name: str, state: dict, op: str, params: dict) -> bool:
    sub = target.targets[name]
    return sub.apply_ordered(state, sub.op_model(op), "attacker", params)


def test_a_struct_ledger_derives_its_conservation_relation() -> None:
    derived = derive_model_target(str(FIXTURE), contract="VulnerableLedger")
    spec = _spec(derived.target)
    # The claim must be evaluable on the seed, or a clean search over it would be
    # a vacuous clean.
    assert spec.missing_paths(derived.target.reset(), "VulnerableLedger") == ()


def test_a_deposit_credits_the_ledger_and_a_donation_breaks_it() -> None:
    derived = derive_model_target(str(FIXTURE), contract="VulnerableLedger")
    target = derived.target
    spec = _spec(target)
    state = target.reset()
    sub_state = state["VulnerableLedger"]

    assert _apply(target, "VulnerableLedger", sub_state, "deposit", {"amount": 100})
    assert sub_state["ledger.users"]["attacker"]["balance"] == 100
    assert sub_state["ledger.total"] == 100
    assert spec.predicate(state) is True

    assert _apply(target, "VulnerableLedger", sub_state, "donate", {"amount": 100})
    assert sub_state["ledger.users"]["attacker"]["balance"] == 0
    assert sub_state["ledger.total"] == 100, "the vulnerable path never debits the total"
    assert spec.predicate(state) is False


def test_the_guarded_twin_holds_the_same_relation() -> None:
    derived = derive_model_target(str(FIXTURE), contract="SafeLedger")
    target = derived.target
    spec = _spec(target)
    state = target.reset()
    sub_state = state["SafeLedger"]

    assert _apply(target, "SafeLedger", sub_state, "deposit", {"amount": 100})
    assert _apply(target, "SafeLedger", sub_state, "donate", {"amount": 100})
    assert sub_state["ledger.users"]["attacker"]["balance"] == 0
    assert sub_state["ledger.total"] == 0
    assert spec.predicate(state) is True, "the control must reject the same sequence"


def test_a_nested_write_and_its_read_use_one_container() -> None:
    """The deposit's balance must land where the invariant and the getter read it."""
    derived = derive_model_target(str(FIXTURE), contract="VulnerableLedger")
    target = derived.target
    state = target.reset()
    sub_state = state["VulnerableLedger"]
    assert _apply(target, "VulnerableLedger", sub_state, "deposit", {"amount": 7})
    assert sub_state["ledger.users"] == {"attacker": {"balance": 7}}
    assert "ledger" not in sub_state, "one slot must not exist in two spellings"


def test_a_chained_assignment_is_evaluated_once() -> None:
    """``ledger.reserve = ledger.reserve = ledger.reserve + amount`` is one add."""
    derived = derive_model_target(str(FIXTURE), contract="VulnerableLedger")
    target = derived.target
    state = target.reset()
    sub_state = state["VulnerableLedger"]
    assert _apply(target, "VulnerableLedger", sub_state, "deposit", {"amount": 100})
    assert _apply(target, "VulnerableLedger", sub_state, "donate", {"amount": 100})
    assert sub_state["ledger.reserve"] == 100, "the reserve credited the donation twice"


def test_a_mapping_of_values_derives_no_struct_ledger() -> None:
    """No member to sum means no claim: an invented one would accuse correct code."""
    derived = derive_model_target(str(FIXTURE), contract="PlainShares")
    ids = [inv.inv_id for inv in derived.target.invariants()]
    assert not any("shares.balance" in inv_id for inv_id in ids), ids


def test_the_lexer_and_the_ast_front_end_derive_the_same_relation() -> None:
    text = (FIXTURE / "VulnerableLedger.sol").read_text()
    surface = next(c for c in scan_source(text, "VulnerableLedger.sol")
                   if c.name == "VulnerableLedger")
    lexer, _report = synthesize(surface)
    ast = derive_model_target(str(FIXTURE), contract="VulnerableLedger")
    assert _spec(lexer) is not None
    assert _spec(ast.target) is not None


@pytest.mark.skipif(not EULER.exists(), reason="the pinned benchmark sources are not fetched")
def test_the_euler_case_seeds_the_storage_its_operations_read() -> None:
    case = next(c for c in load_manifest("benchmarks/historical/manifest.json")
                if c.id == "euler-2023-donation")
    assert "eTokenLookup" not in str(case.setup)
    assert case.setup["EToken"]["__ns_AssetStorage"]["totalBalances"] == 100
    assert case.invariant["balances"] == "__ns_AssetStorage.users"

    derived = derive_model_target(str(EULER), contract="EToken")
    spec = _spec(derived.target, "conservation:__ns_AssetStorage.users.balance-"
                                 "__ns_AssetStorage.totalBalances")
    apply_seed(derived.target.seed, copy.deepcopy(case.setup))
    state = derived.target.reset()
    assert state["EToken"]["__ns_AssetStorage"]["totalBalances"] == 100
    assert state["EToken"]["__ns_AssetStorage"]["users"]["attacker"]["balance"] == 100
    # Both the derived claim and the case's declared claim are evaluable on the
    # seeded state, in the contract's own scope: an unevaluable claim is never
    # satisfied, so a claim whose paths do not resolve is a vacuous clean.
    assert spec.missing_paths(state, "EToken") == ()
    assert spec.evaluate(state) is True
    for declared in case_invariants(case):
        assert declared.missing_paths(state, "EToken") == ()
        assert declared.evaluate(state["EToken"]) is True
