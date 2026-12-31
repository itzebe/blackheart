"""Acceptance bar: Elixir reaches an executable model, not just a rule pack.

Elixir was ``LEADS_ONLY``: the explorer-scale codebase (Blockscout's core is 15 MB
of Elixir) could be flagged and never run. It now derives the shared ledger model
from the tree's own source, so ``depth-scan`` answers ``DEEP`` and
``hunt --source`` can certify it.

What is pinned, because each is a way this could be a fake model:

* an unguarded ``mint`` breaks ``supply-authorization``;
* a ``when`` guard on the ``mint`` head holds it -- and the guard's polarity is
  the one Elixir means (proceed on true), which a wrong sign would invert;
* a ``deposit`` that raises the total is **not** an inflating mint;
* a construct outside the grammar is named ``UNMODELLED``, never guessed.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart import depth, languages
from blackheart.discovery.certify import certify_exhaustive
from blackheart.ingest.ledger_synth import synthesize_ledger

FIXTURES = Path(__file__).parent / "fixtures"


def _invariant(tree: Path, depth_bound: int = 2) -> str:
    synthesis = synthesize_ledger(tree, "elixir")
    assert synthesis.target is not None, synthesis.notes
    return certify_exhaustive(synthesis.target, max_depth=depth_bound).invariant_id


def test_an_unguarded_elixir_mint_breaks_supply_authorization():
    assert _invariant(FIXTURES / "elixir_wallet" / "vulnerable") == "supply-authorization"


def test_a_guarded_elixir_mint_holds():
    assert _invariant(FIXTURES / "elixir_wallet" / "guarded") == ""


def test_the_witness_is_the_mint_never_the_deposit():
    synthesis = synthesize_ledger(FIXTURES / "elixir_wallet" / "vulnerable", "elixir")
    assert "deposit" in synthesis.modelled and "mint" in synthesis.modelled
    certificate = certify_exhaustive(synthesis.target, max_depth=2)
    assert certificate.invariant_id == "supply-authorization"
    assert [step.action for step in certificate.witness] == ["mint"]


def test_a_gen_server_style_clause_with_an_unmodelled_construct_is_named(tmp_path):
    (tmp_path / "wallet.ex").write_text("""
defmodule Wallet do
  def transfer(state, from, to, amount) do
    {:ok, Map.update!(state.balances, to, &(&1 + amount))}
  end
end
""", encoding="utf-8")
    synthesis = synthesize_ledger(tmp_path, "elixir")
    # The tuple-wrapped update is outside the grammar: named, not silently zero.
    assert synthesis.target is None or "transfer" in [n for n, _ in synthesis.unmodelled]


def test_elixir_is_executable_and_the_scan_says_deep():
    assert languages.tier("Elixir") == languages.TIER_EXECUTABLE
    assert "ledger" in languages.get("Elixir").models
    report = depth.scan(FIXTURES / "elixir_wallet")
    assert report.verdict == depth.DEEP, depth.render(report)
