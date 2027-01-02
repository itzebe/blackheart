"""Acceptance bar for ``blackheart funnel``: what the model read, and what it derived.

The load-bearing property is the one the command exists for: a tree the model can
read perfectly and derives nothing for is **blocked**, never clean. Every test
below pins one half of that sentence.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from blackheart.funnel import bare_id, family_of, run_funnel

ROOT = Path(__file__).resolve().parent.parent
REGISTRY = ROOT / "tests" / "fixtures" / "registry"
PLAIN = ROOT / "tests" / "fixtures" / "registry_plain"
SOLVENCY = ROOT / "tests" / "fixtures" / "solvency"
FACTORY = ROOT / "tests" / "fixtures" / "factory_vault"
SHARE_ISSUANCE = ROOT / "tests" / "fixtures" / "share_issuance"


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-m", "blackheart", *args], cwd=ROOT,
                          capture_output=True, text=True, timeout=240)


def test_a_tree_that_derives_nothing_is_blocked_not_clean() -> None:
    report = run_funnel(str(PLAIN))
    row = report.rows[0]
    # The model read every operation: the gap is derivation, not parsing.
    assert (row.modelled, row.entry_points) == (1, 1)
    assert row.properties == ()
    assert row.status == "NO_PROPERTY"
    assert "no property was derived" in report.blocked()


def test_the_cli_exits_two_on_a_tree_with_no_property() -> None:
    result = run("funnel", "--source", str(PLAIN))
    assert result.returncode == 2, result.stdout + result.stderr
    assert "BLOCKED - no property was derived" in result.stdout
    assert "the model backlog, not a clean result" in result.stdout


def test_a_tree_with_a_property_is_not_blocked() -> None:
    report = run_funnel(str(SOLVENCY))
    assert report.blocked() == ""
    assert "solvency" in report.families()
    assert run("funnel", "--source", str(SOLVENCY)).returncode == 0


def test_the_composition_supplies_a_property_the_contract_cannot_derive_alone() -> None:
    report = run_funnel(str(SOLVENCY))
    bank = next(r for r in report.rows if r.name == "VulnerableBank")
    assert bank.single == (), "a lone bank derives no invariant; the composition does"
    assert any("solvency" in p for p in bank.composed)
    assert bank.status == "PROPERTY"


def test_a_truncated_profile_fails_closed() -> None:
    report = run_funnel(str(FACTORY), max_contracts=1)
    assert report.truncated
    assert "partial profile is not the tree's" in report.blocked()
    result = run("funnel", "--source", str(FACTORY), "--max-contracts", "1")
    assert result.returncode == 2


def test_an_interface_is_counted_but_is_not_a_target(tmp_path: Path) -> None:
    (tmp_path / "IThing.sol").write_text(
        "pragma solidity ^0.8.20;\n"
        "interface IThing { function poke() external; }\n"
        "contract Thing { uint256 public value; "
        "function poke() external { value += 1; } }\n",
        encoding="utf-8")
    report = run_funnel(str(tmp_path))
    kinds = {r.name: r.status for r in report.rows}
    assert kinds["IThing"] == "NOT_A_TARGET"
    assert kinds["Thing"] != "NOT_A_TARGET"
    # An interface alone cannot satisfy the measurement.
    assert report.with_property or report.blocked()


def test_no_compose_reports_the_single_contract_layer_only() -> None:
    report = run_funnel(str(SOLVENCY), compose=False)
    bank = next(r for r in report.rows if r.name == "VulnerableBank")
    assert bank.composed == ()
    assert bank.properties == ()


def test_an_unknown_contract_name_is_refused() -> None:
    result = run("funnel", "--source", str(SOLVENCY), "--contract", "Nope")
    assert result.returncode == 2
    assert "is not in" in result.stderr


def test_json_is_machine_readable() -> None:
    result = run("funnel", "--source", str(PLAIN), "--json")
    payload = json.loads(result.stdout)
    assert payload["total_contracts"] == 1
    assert payload["contracts"][0]["status"] == "NO_PROPERTY"
    assert payload["blocked"]
    assert payload["truncated"] is False


def test_deep_attaches_the_pipeline_verdict_and_never_upgrades_it() -> None:
    report = run_funnel(str(SHARE_ISSUANCE), deep=True)
    assert report.deep is not None
    assert report.deep["status"] == "REPRODUCED"
    assert report.deep["invariant"] == "round-trip:share-issuance"
    assert "CONFIRMED" not in json.dumps(report.deep)


def test_family_and_bare_id_group_a_composed_instance() -> None:
    assert family_of("Bank:solvency:balanceOf-Token", "Bank") == "solvency"
    assert family_of("solvency:balanceOf-Token") == "solvency"
    assert family_of("Child@Factory:child:conservation:x", "Child") == "conservation"
    assert family_of("Vault#2:authorization:owner", "Vault") == "authorization"
    assert bare_id("Bank:solvency:x", "Bank") == "solvency:x"
    assert bare_id("share-price-never-falls", "Bank") == "share-price-never-falls"


# -- naming the class a surface *is* -----------------------------------------

ADVERSARIAL = ROOT / "harnesses" / "adversarial"


def test_a_surface_with_no_state_property_names_the_layer_that_prices_it() -> None:
    # "Derived nothing" and "not a state-invariant class" are different answers.
    # A lending market's defect is a price the attacker moves; naming the class
    # is what keeps the backlog honest.
    report = run_funnel(str(ADVERSARIAL / "src"), compose=False)
    row = next(r for r in report.rows if r.name == "VulnerableLendingMarket")
    assert row.status == "NO_PROPERTY"
    assert row.properties == ()
    assert row.venue == "lending"
    assert "class: lending" in report.render()
    assert "the manipulation layer prices this" in report.render()


def test_a_surface_no_layer_reads_says_so_rather_than_inventing_a_class() -> None:
    report = run_funnel(str(ADVERSARIAL / "src"), compose=False)
    row = next(r for r in report.rows if r.name == "SpotOracle")
    assert row.venue == ""
    assert row.class_note
    assert row.class_note in report.render()


def test_a_class_is_not_a_property_and_the_verdict_stays_fail_closed(
        tmp_path: Path) -> None:
    # The classifier answering "lending" must not turn a propertyless tree into
    # a pass: a class is what the surface is, never what must hold about it.
    (tmp_path / "Market.sol").write_text(
        """pragma solidity ^0.8.20;
interface IOracle { function price(address asset) external view returns (uint256); }
contract Market {
    IOracle public oracle;
    mapping(address => uint256) public collateralOf;
    mapping(address => uint256) public debtOf;
    function depositCollateral(uint256 amount) external { collateralOf[msg.sender] += amount; }
    function borrow(uint256 amount) external {
        uint256 maxDebt = (collateralOf[msg.sender] * oracle.price(address(this))) / 2e18;
        require(debtOf[msg.sender] + amount <= maxDebt, "undercollateralised");
        debtOf[msg.sender] += amount;
    }
}
""", encoding="utf-8")
    report = run_funnel(str(tmp_path))
    row = next(r for r in report.rows if r.name == "Market")
    assert row.venue == "lending"
    assert row.status == "NO_PROPERTY"
    assert "no property was derived" in report.blocked()
    assert run("funnel", "--source", str(tmp_path)).returncode == 2


def test_the_lending_twins_are_one_source_so_no_state_invariant_separates_them() -> None:
    # The decisive fact behind the classification: the vulnerable and guarded
    # markets differ only in the oracle the deployment wires in. A state
    # invariant over this source cannot discriminate them, which is why the
    # class belongs to the manipulation layer.
    import re

    text = (ADVERSARIAL / "src" / "vault" / "LendingMarket.sol").read_text(
        encoding="utf-8")

    def body(name: str) -> str:
        start = text.index("contract " + name)
        end = text.index("}", text.index("function borrow", start))
        segment = re.sub(r"//[^\n]*", "", text[start:end])
        segment = re.sub(r"\b(Vulnerable|Safe)LendingMarket\b", "M", segment)
        return re.sub(r"\s+", " ", segment).strip()

    assert body("VulnerableLendingMarket") == body("SafeLendingMarket")


# --------------------------------------------------------------------------- #
# A Rust tree's executable model is the Anchor/pallet target. The funnel used to
# answer BLOCKED for every one of them -- "no property" over a model that asserts
# two -- so the denominator has to travel with the verdict here too.
# --------------------------------------------------------------------------- #

ANCHOR_GUARDED = """
use anchor_lang::prelude::*;
#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> { Ok(()) }
}
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
"""

ANCHOR_VULNERABLE = """
use anchor_lang::prelude::*;
#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> { Ok(()) }
}
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: AccountInfo<'info>,
    pub authority: Signer<'info>,
}
"""


def _anchor_tree(tmp_path: Path, source: str) -> Path:
    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text(source, encoding="utf-8")
    return src


def test_an_anchor_program_is_measured_not_blocked(tmp_path):
    report = run_funnel(str(_anchor_tree(tmp_path, ANCHOR_GUARDED)))
    assert report.blocked() == "", "a model that asserts properties is not blocked"
    row = report.rows[0]
    assert row.kind == "anchor"
    # `authorization` is the raw-account class and `unbound-account` the typed
    # one; both are derived, and both are the model's own claims.
    assert row.properties == ("authorization", "unbound-account", "cpi-program-id")
    assert row.entry_points == row.modelled == 1, "every account is bound here"
    assert row.complete is True


def test_an_unbound_anchor_account_lowers_the_denominator(tmp_path):
    report = run_funnel(str(_anchor_tree(tmp_path, ANCHOR_VULNERABLE)))
    row = report.rows[0]
    assert row.entry_points == 1
    assert row.modelled == 0, "an unbound writable account is not a modelled instruction"
    assert row.unmodelled == 1
    assert row.complete is False
    assert "lamport arithmetic" in row.reason, "the body gap is named, not implied"


def test_a_tree_with_no_model_still_reports_its_gap(tmp_path):
    (tmp_path / "README.md").write_text("prose only", encoding="utf-8")
    report = run_funnel(str(tmp_path))
    assert report.blocked(), "a tree with no model is still blocked"
    assert "no model could be derived" in report.blocked()


# A tree whose own path holds a `tests/` segment used to be invisible: the
# walkers compared *absolute* parts, so every fixture under tests/ looked like a
# harness. The rule has to be judged against the root the operator named.
JS_TOKEN = """
export class Token {
  constructor() { this.balances = {}; this.total = 0; }
  transfer(sender, to, amount) { this.balances[to] += amount; }
}
"""


def test_a_tree_under_a_tests_path_is_still_the_target(tmp_path):
    nested = tmp_path / "tests" / "fixtures" / "js_vault"
    nested.mkdir(parents=True)
    (nested / "token.js").write_text(JS_TOKEN, encoding="utf-8")
    report = run_funnel(str(nested))
    assert report.blocked() == "", "naming the tree directly makes it the target"
    assert report.rows[0].kind == "javascript"
    assert report.rows[0].properties, "the ledger model derives its properties"


def test_a_harness_dir_inside_the_tree_is_still_skipped(tmp_path):
    root = tmp_path / "tree"
    (root / "test").mkdir(parents=True)
    (root / "test" / "token.test.js").write_text(JS_TOKEN, encoding="utf-8")
    report = run_funnel(str(root))
    assert report.blocked(), "a monkeypatched-harness dir is not the attack surface"
    assert "needs a balances map" in report.blocked() or "no model" in report.blocked()


def test_every_class_in_a_tree_is_measured(tmp_path):
    """A tree with two ledger classes is two contracts, not one.

    It used to be read once (`1 of 2`, blocked); each class is now its own row, so
    the denominator and the measurement agree.
    """
    root = tmp_path / "two_tokens"
    root.mkdir()
    (root / "a_token.js").write_text(JS_TOKEN, encoding="utf-8")
    (root / "b_token.js").write_text(JS_TOKEN.replace("Token", "Vault"), encoding="utf-8")
    report = run_funnel(str(root))
    assert "2 of 2" in report.verdict_line()
    assert report.blocked() == ""
    assert {row.name for row in report.rows} == {"Token", "Vault"}
    assert all(row.properties for row in report.rows)
