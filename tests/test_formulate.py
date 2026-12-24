"""Formulate exploitation from the codebase itself, across every lever.

The layer is judged on four things, and each is a test here: it finds a **money**
bug, an **authority** bug, and a bug in a **non-EVM** model with the same
machinery; it refuses to call a guarded twin a finding; and a tree no engine can
execute is `BLIND` with its leads named untestable, never clean.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from blackheart.formulate import (
    BLIND,
    FALSIFIED,
    HELD,
    UNTESTABLE,
    FormulationReport,
    Hypothesis,
    Lever,
    derive,
    falsify,
    formulate,
)

FIXTURES = Path(__file__).parent / "fixtures"

JS_VULNERABLE = """
export class Token {
  constructor() {
    this.balances = {};
    this.total = 0;
  }
  transfer(from, to, amount) {
    this.balances[to] += amount;
  }
}
"""

JS_GUARDED = """
export class Token {
  constructor() {
    this.balances = {};
    this.total = 0;
  }
  transfer(from, to, amount) {
    if (this.balances[from] < amount) throw new Error("insufficient");
    this.balances[from] -= amount;
    this.balances[to] += amount;
  }
}
"""


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_an_authority_bug_is_found_without_any_money_involved():
    """A lever is not a bug type: this one needs no value at all."""
    report = formulate(source=str(FIXTURES / "proxy_trust"), depth=2, budget=20_000)
    assert report.status == FALSIFIED
    found = report.found
    assert found, report.render()
    authority = [h for h in found if h.lever is Lever.AUTHORITY]
    assert authority, [h.to_dict() for h in found]
    hypothesis = authority[0]
    assert "authorization:implementation" in hypothesis.detail
    assert hypothesis.sequence and hypothesis.sequence[0][0].endswith("upgrade")
    # Every derived hypothesis cites a structural fact, not a name in a comment.
    assert hypothesis.evidence


def test_a_guarded_twin_is_not_a_finding(tmp_path: Path):
    """The same lever machinery must stay quiet on the control."""
    target = tmp_path / "tree"
    target.mkdir()
    (target / "GuardedProxy.sol").write_text(
        (FIXTURES / "proxy_trust" / "GuardedProxy.sol").read_text(), encoding="utf-8")
    report = formulate(source=str(target), depth=2, budget=20_000)
    assert report.status != FALSIFIED, report.render()
    assert not report.found


def test_money_is_one_lever_and_capital_is_funded():
    """The exchange-rate break needs no own funds: the actor is funded and repays."""
    report = formulate(source=str(FIXTURES / "natspec_vault"), depth=2, budget=20_000)
    assert report.status == FALSIFIED, report.render()
    money = [h for h in report.found if h.lever is Lever.MONEY]
    assert money
    engines = {h.engine for h in money}
    assert engines & {"flash bundles", "certifier"}
    # A value-moving witness names what it took, never "state changed".
    assert any(h.value_moved > 0 or h.impact for h in money)


def test_a_non_evm_codebase_uses_the_same_machinery(tmp_path: Path):
    """A JavaScript model is falsified by the same levers -- not a special case."""
    tree = tmp_path / "js"
    tree.mkdir()
    _write(tree, "token.js", JS_VULNERABLE)
    report = formulate(source=str(tree), depth=3, budget=40_000)
    assert report.language == "javascript"
    assert report.status == FALSIFIED, report.render()
    assert any(h.lever is Lever.MONEY for h in report.found)
    assert report.levers.get("state", 0) >= 1


def test_a_non_evm_guarded_twin_is_clean(tmp_path: Path):
    tree = tmp_path / "js"
    tree.mkdir()
    _write(tree, "token.js", JS_GUARDED)
    report = formulate(source=str(tree), depth=3, budget=40_000)
    assert report.status != FALSIFIED, report.render()
    assert not report.found


def test_a_tree_no_engine_can_run_is_blind_not_clean(tmp_path: Path):
    tree = tmp_path / "prose"
    tree.mkdir()
    _write(tree, "NOTES.md", "A design note. No code, no model.\n")
    report = formulate(source=str(tree), depth=2, budget=5_000)
    assert report.tier == BLIND
    assert report.status == BLIND
    assert report.blind_spots and "no model could be derived" in report.blind_spots[0]
    assert not report.found
    assert report.untestable or not report.hypotheses
    for hypothesis in report.hypotheses:
        assert hypothesis.verdict == UNTESTABLE


def test_a_time_gated_target_derives_the_ordering_lever():
    report = formulate(source=str(FIXTURES / "timelock"), depth=2, budget=20_000)
    levers = {h.lever for h in report.hypotheses}
    assert Lever.ORDERING in levers, report.render()


def test_the_report_always_carries_its_bound_and_its_blind_spots():
    report = formulate(source=str(FIXTURES / "natspec_vault"), depth=2, budget=20_000)
    assert report.bound.get("depth") == 2
    assert report.bound.get("certifier")
    assert isinstance(report.blind_spots, list)
    # A held verdict says it is bounded, never that the target is clean.
    held = [h for h in report.hypotheses if h.verdict == HELD]
    if held:
        assert "bounded" in report.note or report.status == FALSIFIED


def test_a_hypothesis_never_claims_without_an_engine_or_a_reason():
    report = formulate(source=str(FIXTURES / "proxy_trust"), depth=1, budget=2_000)
    for hypothesis in report.hypotheses:
        assert hypothesis.lever in Lever
        if hypothesis.verdict == UNTESTABLE:
            assert hypothesis.blind_spot
        elif hypothesis.verdict == FALSIFIED:
            assert hypothesis.engine


def test_the_harness_names_its_own_limits():
    """A report is a set of leads: the render must say so, every time."""
    report = formulate(source=str(FIXTURES / "proxy_trust"), depth=1, budget=2_000)
    assert "never findings" in report.render()


def test_cli_exit_codes(tmp_path: Path):
    def run(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-m", "blackheart", "formulate", *args],
                              capture_output=True, text=True, timeout=300)

    found = run("--source", str(FIXTURES / "proxy_trust"), "--depth", "2",
                "--budget", "20000", "--json")
    assert found.returncode == 0, found.stderr[-800:]
    payload = json.loads(found.stdout)
    assert payload["status"] == FALSIFIED
    assert any(h["lever"] == "authority" for h in payload["found"])

    tree = tmp_path / "prose"
    tree.mkdir()
    _write(tree, "NOTES.md", "words only\n")
    blind = run("--source", str(tree), "--depth", "1", "--budget", "100")
    assert blind.returncode == 2, blind.stdout[-800:]


@pytest.mark.slow
def test_the_solvency_break_is_reproduced_at_depth_four():
    """The composed lending pair is reproduced inside depth four."""
    report = formulate(source=str(FIXTURES / "solvency"), contract="VulnerableBank",
                       depth=4, budget=400_000, flash_depth=2)
    assert report.status == FALSIFIED, report.render()
    money = [h for h in report.found if h.lever is Lever.MONEY]
    assert money
    assert "solvency" in money[0].detail
    # The certifier now finds the shorter `approve -> deposit -> withdraw` witness;
    # the attack is a sequence inside the bound, not a fixed length. Pin the bound,
    # not an exact count -- a shorter witness is the same finding.
    seq = len(money[0].sequence)
    assert 2 <= seq <= 4, money[0].sequence
