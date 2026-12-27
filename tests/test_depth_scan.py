"""Acceptance bar: depth-scan measures per-chain depth and never overstates it."""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart import depth


def _tree(root: Path) -> Path:
    (root / "src").mkdir(parents=True)
    (root / "src" / "Vault.sol").write_text("contract Vault {}\n", encoding="utf-8")
    (root / "src" / "Wallet.kt").write_text("class Wallet\n", encoding="utf-8")
    (root / "src" / "vault.move").write_text(
        "module v {\n  struct S has key { total: u64, balances: Table<address, u64> }\n"
        "  public entry fun mint(account: &signer, amount: u64) { }\n}\n",
        encoding="utf-8")
    (root / "vendor").mkdir()
    (root / "vendor" / "Dep.sol").write_text("contract Dep {}\n", encoding="utf-8")
    (root / "test").mkdir()
    (root / "test" / "Vault.t.sol").write_text("contract T {}\n", encoding="utf-8")
    return root


def test_each_chain_reports_the_deepest_layer_it_has(tmp_path: Path):
    report = depth.scan(_tree(tmp_path / "t"))

    by_language = {c.language: c for c in report.chains}
    assert by_language["Solidity"].status == depth.DEEP
    assert by_language["Solidity"].tier == "EXECUTABLE"
    # Move now carries the ledger model, so it is deep; Kotlin is a rule pack.
    assert by_language["Move"].status == depth.DEEP
    assert by_language["Kotlin"].status == depth.LEADS_ONLY


def test_a_chain_with_no_model_is_a_gap_whatever_its_file_count(tmp_path: Path):
    report = depth.scan(_tree(tmp_path / "t"))

    assert report.verdict == "SHALLOW"
    assert {c.language for c in report.gaps} == {"Kotlin"}
    # one Solidity file, one Kotlin file: the count never changes the verdict
    for gap in report.gaps:
        assert gap.next_action
        assert "model" in gap.next_action or "rule pack" in gap.next_action


def test_harness_and_vendored_files_are_not_counted(tmp_path: Path):
    report = depth.scan(_tree(tmp_path / "t"))

    solidity = next(c for c in report.chains if c.language == "Solidity")
    assert solidity.files == 1  # src/Vault.sol only: vendor/ and test/ are excluded


def test_a_rule_pack_chain_never_reads_as_deep(tmp_path: Path):
    root = tmp_path / "t"
    (root / "src").mkdir(parents=True)
    (root / "src" / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")

    report = depth.scan(root)

    chain = next(c for c in report.chains if c.language in ("C/C++", "C", "C++"))
    assert chain.status == depth.LEADS_ONLY
    assert chain.shallow
    assert report.verdict == "SHALLOW"


def test_render_states_that_a_tier_is_not_a_coverage_claim(tmp_path: Path):
    text = depth.render(depth.scan(_tree(tmp_path / "t")))

    assert "not a coverage claim" in text
    assert "SHALLOW" in text


def test_a_missing_directory_fails_loudly(tmp_path: Path):
    with pytest.raises(NotADirectoryError):
        depth.scan(tmp_path / "nope")
