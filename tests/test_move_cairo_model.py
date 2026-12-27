"""Acceptance bar: Move and Cairo reach an executable model, not just a spec.

These are the two blockchain languages that were ``REPRO_ONLY``: a declarative
spec could be replayed, but no witness could be produced from the tree's own
source. Both now derive the shared ledger model, so ``blackheart depth-scan``
answers ``DEEP`` and ``blackheart hunt --source`` can certify them.

What is pinned, because each is a way this could be a fake model:

* an unguarded ``mint`` breaks ``supply-authorization`` on Move **and** Cairo;
* a guarded ``mint`` holds on both;
* a ``deposit`` that raises the total is **not** an inflating mint (precision);
* a framework ``coin::mint_to`` is *named* ``UNMODELLED``, never silently dropped;
* Move/Cairo amounts are unsigned: a subtraction below zero aborts, so a plain
  ``withdraw`` is not a ``non-negative`` violation (the JS/Python models are
  signed on purpose and stay that way).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart import depth, languages
from blackheart.discovery.certify import certify_exhaustive
from blackheart.ingest.ledger_synth import synthesize_ledger
from blackheart.ingest.source_model import derive_model_target

FIXTURES = Path(__file__).parent / "fixtures"


def _invariant(language: str, tree: Path, depth_bound: int = 2) -> str:
    synthesis = synthesize_ledger(tree, language)
    assert synthesis.target is not None, synthesis.notes
    return certify_exhaustive(synthesis.target, max_depth=depth_bound).invariant_id


def test_an_unguarded_move_mint_breaks_supply_authorization():
    assert _invariant("move", FIXTURES / "move_ledger" / "vulnerable") == "supply-authorization"


def test_a_guarded_move_mint_holds():
    assert _invariant("move", FIXTURES / "move_ledger" / "guarded") == ""


def test_an_unguarded_cairo_mint_breaks_supply_authorization():
    assert _invariant("cairo", FIXTURES / "cairo_ledger" / "vulnerable") == "supply-authorization"


def test_a_guarded_cairo_mint_holds():
    assert _invariant("cairo", FIXTURES / "cairo_ledger" / "guarded") == ""


@pytest.mark.parametrize(("language", "tree"), [
    ("move", "move_ledger/vulnerable"),
    ("cairo", "cairo_ledger/vulnerable"),
])
def test_a_deposit_is_not_an_inflating_mint(language, tree):
    """A deposit raises the total and is legitimate: the flag is name-gated."""

    synthesis = synthesize_ledger(FIXTURES / tree, language)
    assert synthesis.target is not None
    assert "deposit" in synthesis.modelled
    target = synthesis.target
    broken = certify_exhaustive(target, max_depth=2).invariant_id
    # the only thing wrong with the vulnerable fixtures is `mint`
    assert broken == "supply-authorization"


def test_a_framework_mint_is_named_unmodelled_never_dropped():
    synthesis = synthesize_ledger(FIXTURES / "move_ledger" / "unsupported", "move")

    assert synthesis.target is not None, synthesis.notes
    names = [name for name, _ in synthesis.unmodelled]
    assert "mint" in names
    reason = dict(synthesis.unmodelled)["mint"]
    assert "framework call" in reason
    assert "mint" not in synthesis.modelled


def test_unsigned_underflow_aborts_like_the_language(tmp_path):
    """`withdraw` beyond the balance is an abort, not a negative balance."""

    (tmp_path / "vault.move").write_text("""
module treasury::vault {
    use std::signer;
    struct Vault has key { total: u64, balances: Table<address, u64> }
    public entry fun withdraw(vault: &mut Vault, account: &signer, amount: u64) {
        let addr = signer::address_of(account);
        let bal = table::borrow_mut(&mut vault.balances, addr);
        *bal = *bal - amount;
        vault.total = vault.total - amount;
    }
}
""", encoding="utf-8")

    assert _invariant("move", tmp_path) != "non-negative"


def test_both_chains_are_executable_and_the_scan_says_deep():
    assert languages.tier("Move") == languages.TIER_EXECUTABLE
    assert languages.tier("Cairo") == languages.TIER_EXECUTABLE
    assert "ledger" in languages.get("Move").models
    assert "ledger" in languages.get("Cairo").models

    for tree in ("move_ledger", "cairo_ledger"):
        report = depth.scan(FIXTURES / tree)
        assert report.verdict == depth.DEEP, depth.render(report)


def test_the_model_is_derived_through_the_source_dispatch():
    derived = derive_model_target(str(FIXTURES / "move_ledger" / "vulnerable"))

    target = derived.target
    assert target is not None
    assert "mint" in {op.name for op in target.ops()}


def test_move_and_cairo_are_detected_from_their_own_files():
    from blackheart.ingest import detect_language

    assert detect_language(str(FIXTURES / "move_ledger" / "vulnerable")) == "move"
    assert detect_language(str(FIXTURES / "cairo_ledger" / "vulnerable")) == "cairo"
    assert detect_language(str(FIXTURES / "cairo_ledger" / "vulnerable" / "src" / "lib.cairo")) == "cairo"
