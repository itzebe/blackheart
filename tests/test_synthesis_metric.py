"""Acceptance bar for the corpus-level synthesis modelling metric.

The metric exists so a modelling improvement can be measured before and after
instead of asserted. These tests pin the two things that would make it
dishonest: a category that does not name the real construct, and a rate that
counts an unreadable file or contract as modelled.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from blackheart.ingest.synthesis_metric import classify_statement, measure_synthesis

ROOT = Path(__file__).resolve().parents[1]

CLEAN = """
pragma solidity 0.8.20;
contract Clean {
    uint256 public total;
    function add(uint256 x) external { total += x; }
}
"""

MESSY = """
pragma solidity 0.8.20;
interface IERC20 { function transfer(address to, uint256 amt) external returns (bool); }
contract Messy {
    uint256 public total;
    IERC20 public token;
    function a(uint256 x) external {
        _helper(x);
    }
    function _helper(uint256 x) internal { total += x; }
    function b() external {
        try token.transfer(msg.sender, 1) { total += 1; } catch { total -= 1; }
    }
    function c() external { unknownHelper(1); }
}
"""


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "blackheart", *args],
        cwd=ROOT, capture_output=True, text=True,
    )


def test_classify_statement_names_the_construct():
    assert classify_statement("try token.f() { } catch { }") == "try-catch"
    assert classify_statement("assembly { let x := 1 }") == "assembly"
    assert classify_statement("while (true) { }") == "unbounded-loop"
    assert classify_statement("for (uint i = 0; i < n; i++) { }") == "dynamic-bound-loop"
    assert classify_statement("x = a ? b : c") == "ternary"
    assert classify_statement("require(_t != address(0x0), \"bad\")") == "guard-parse"
    assert classify_statement("if (keccak256(\"x\") == h)") == "condition-parse"
    assert classify_statement("IERC20 t = IERC20(a())") == "call-initializer"
    assert classify_statement("_deposit(a, b, c)") == "internal-call"
    assert classify_statement("something weird") == "other"


def test_measure_reports_rate_and_histogram(tmp_path: Path):
    (tmp_path / "Clean.sol").write_text(CLEAN)
    (tmp_path / "Messy.sol").write_text(MESSY)
    metric = measure_synthesis(tmp_path)
    assert metric.files == 2
    assert metric.contracts == 3
    assert metric.operations == 4
    assert metric.modelled == 3
    assert metric.unmodelled_ops == 1
    assert metric.unmodelled_statements == 1
    assert abs(metric.rate - 0.75) < 1e-9
    # `a` delegates to a modelled helper and is modelled; `b`'s try/catch is now
    # a bounded two-branch call and is modelled too; `c` calls an unknown helper
    # and stays the one internal-call gap.
    assert metric.categories == {"internal-call": 1}
    assert metric.errors == 0
    # No inheritance in this tree, so the stable own-operations rate matches.
    assert metric.own_operations == metric.operations
    assert metric.own_modelled == metric.modelled
    # Worst file is listed first, with its modelled/total split.
    assert metric.worst_files[0][0].endswith("Messy.sol")
    assert metric.worst_files[0][1:] == (2, 3)


def test_a_fully_modelled_tree_is_one_hundred_percent(tmp_path: Path):
    (tmp_path / "Clean.sol").write_text(CLEAN)
    metric = measure_synthesis(tmp_path)
    assert metric.operations == 1
    assert metric.modelled == 1
    assert metric.rate == 1.0
    assert metric.unmodelled_statements == 0
    assert metric.categories == {}


def test_excluded_directories_are_not_read(tmp_path: Path):
    (tmp_path / "Clean.sol").write_text(CLEAN)
    vendored = tmp_path / "lib"
    vendored.mkdir()
    (vendored / "Vendored.sol").write_text(MESSY)
    metric = measure_synthesis(tmp_path)
    assert metric.files == 1
    assert metric.contracts == 1


def test_a_file_that_yields_no_operations_does_not_inflate_the_rate(tmp_path: Path):
    (tmp_path / "Clean.sol").write_text(CLEAN)
    (tmp_path / "Broken.sol").write_text("contract Broken { function ( }")
    metric = measure_synthesis(tmp_path)
    # The broken file contributes no operations, so it neither raises nor
    # inflates the rate -- a file that yields no model is never counted as one.
    assert metric.operations == 1
    assert metric.modelled == 1
    assert metric.rate == 1.0


def test_an_unreadable_path_is_an_error_not_a_pass(tmp_path: Path):
    (tmp_path / "Clean.sol").write_text(CLEAN)
    # A path that cannot be read must be counted as an error, never modelled.
    (tmp_path / "Broken.sol").mkdir()
    metric = measure_synthesis(tmp_path)
    assert metric.errors >= 1
    assert metric.modelled == 1
    assert metric.rate == 1.0


def test_cli_emits_json(tmp_path: Path):
    (tmp_path / "Clean.sol").write_text(CLEAN)
    result = run("synthesis-metric", str(tmp_path), "--json")
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["files"] == 1
    assert payload["modelling_rate"] == 1.0


def test_cli_text_report_names_the_rate(tmp_path: Path):
    (tmp_path / "Clean.sol").write_text(CLEAN)
    (tmp_path / "Messy.sol").write_text(MESSY)
    result = run("synthesis-metric", str(tmp_path))
    assert result.returncode == 0, result.stderr
    assert "modelling rate" in result.stdout
    assert "internal-call" in result.stdout


def test_empty_path_is_reported_not_silent(tmp_path: Path):
    result = run("synthesis-metric", str(tmp_path))
    assert result.returncode == 2
    assert "no Solidity operations" in result.stderr
