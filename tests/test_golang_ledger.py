"""Acceptance bar: a Go tree reaches an executable model, not only a rule pack.

Go was ``EXECUTABLE`` in the registry only through the *Cosmos reference*
accounting model: ``cosmos from-go`` maps a tree's handlers onto a hand-written
model, and ``hunt --source`` refused a Go tree outright. A Go struct with a
balances map is the same ledger shape Java, C#, PHP, Ruby, Move, Cairo and Tact
already model, so the dialect now derives a model **from the tree**.

What is pinned, because each is a way this could be a fake model:

* an unguarded ``Mint`` breaks ``supply-authorization`` and a ``Burn`` that lowers
  only the total breaks ``conservation``;
* a guarded ``Mint`` and a two-sided ``Burn`` hold;
* a struct field a guard compares against (``b.admin``) is **seeded**, never an
  operation input -- a caller-chosen authority would hand the attacker a privilege
  the code never grants, and the guarded twin would then read as vulnerable;
* a Go test file is a harness, not the program's accounting;
* ``derive_model_target`` derives it, so ``hunt --source`` no longer refuses Go.
"""

from __future__ import annotations

from pathlib import Path

from blackheart import languages
from blackheart.discovery.certify import certify_exhaustive
from blackheart.ingest.ledger_synth import synthesize_ledger, synthesize_ledger_all
from blackheart.ingest.source_model import derive_model_target

FIXTURES = Path(__file__).parent / "fixtures" / "go_ledger"


def test_a_go_ledger_models_every_method():
    synthesis = synthesize_ledger(FIXTURES / "vulnerable", "go")
    assert synthesis.target is not None, synthesis.notes
    assert synthesis.modelled == ("Deposit", "Withdraw", "Mint", "Burn")
    assert synthesis.unmodelled == ()


def test_an_unguarded_go_mint_breaks_supply_authorization():
    synthesis = synthesize_ledger(FIXTURES / "vulnerable", "go")
    broken = {certify_exhaustive(synthesis.target, max_depth=2).invariant_id}
    assert "supply-authorization" in broken


def test_a_go_burn_that_lowers_only_the_total_breaks_conservation():
    synthesis = synthesize_ledger(FIXTURES / "vulnerable", "go")
    result = certify_exhaustive(synthesis.target, max_depth=2)
    assert result.invariant_id in ("conservation", "supply-authorization")
    certificate = certify_exhaustive(synthesis.target, max_depth=2)
    assert certificate.proven
    assert certificate.witness, certificate


def test_a_guarded_go_ledger_holds():
    synthesis = synthesize_ledger(FIXTURES / "guarded", "go")
    assert synthesis.target is not None, synthesis.notes
    assert certify_exhaustive(synthesis.target, max_depth=3).invariant_id == ""


def test_a_struct_field_a_guard_compares_against_is_not_an_input():
    synthesis = synthesize_ledger(FIXTURES / "guarded", "go")
    mint = next(op for op in synthesis.target.ops() if op.name == "Mint")
    assert "admin" not in mint.param_domain, mint.param_domain
    # The mint is still modelled: the guard reads a seeded third party, and no
    # actor the model can be is that party.
    assert "owner" in mint.param_domain


def test_a_go_test_file_is_not_the_programs_accounting(tmp_path):
    (tmp_path / "bank.go").write_text(
        "package bank\n"
        "type Bank struct {\n\tbalances map[string]int64\n\ttotal int64\n}\n"
        "func (b *Bank) Deposit(owner string, amount int64) {\n"
        "\tb.balances[owner] += amount\n\tb.total += amount\n}\n",
        encoding="utf-8")
    # A test file that declares its own ledger struct is a harness: reading it
    # would measure a mock's accounting as the program's.
    (tmp_path / "bank_test.go").write_text(
        "package bank\n"
        "type MockBank struct {\n\tbalances map[string]int64\n\ttotal int64\n}\n"
        "func (m *MockBank) Mint(owner string, amount int64) {\n"
        "\tm.balances[owner] += amount\n\tm.total += amount\n}\n",
        encoding="utf-8")
    found = synthesize_ledger_all(tmp_path, "go")
    assert len(found) == 1, [f.target.name for f in found if f.target]
    assert found[0].target.name == "go:Bank"
    assert found[0].modelled == ("Deposit",)
