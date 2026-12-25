"""Universal intake: traverse any tree, never crash, never claim a clean pass.

The bar is the operator's: an old, huge, mixed or malformed tree must be walked
to completion, every language it carries must be named, and a language the
build cannot open must make the result INCOMPLETE -- never "clean".
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from blackheart.intake import detect_language, intake, walk_tree

ROOT = Path(__file__).resolve().parent.parent

SOLIDITY = "pragma solidity 0.8.20;\ncontract A { function f() external {} }\n"
RUST = ("#[pallet::call]\nimpl<T: Config> Pallet<T> { "
        "pub fn f(origin: OriginFor<T>) -> DispatchResult { Ok(()) } }\n")
GO = "package main\nfunc main() {}\n"
VYPER = "@external\ndef f():\n    pass\n"


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "blackheart", *args],
                          capture_output=True, text=True, cwd=ROOT)


def test_walks_a_mixed_tree_and_names_every_gap(tmp_path: Path):
    (tmp_path / "a.sol").write_text(SOLIDITY, encoding="utf-8")
    (tmp_path / "b.vy").write_text(VYPER, encoding="utf-8")
    (tmp_path / "c.rs").write_text(RUST, encoding="utf-8")
    (tmp_path / "d.go").write_text(GO, encoding="utf-8")
    (tmp_path / "e.move").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    (tmp_path / "f.js").write_text("function f() {}", encoding="utf-8")
    (tmp_path / "g.md").write_text("# docs", encoding="utf-8")
    (tmp_path / "h.json").write_text("{}", encoding="utf-8")
    (tmp_path / "bin.dat").write_bytes(b"\x00\x01\x02")
    (tmp_path / "big.sol").write_text("// " + "x" * 3_000_000, encoding="utf-8")
    os.symlink(tmp_path, tmp_path / "loop")

    result = intake(tmp_path, max_file_bytes=1_000_000)

    assert result.status == "INCOMPLETE"
    assert not result.complete
    assert {"solidity", "vyper", "rust", "go", "move", "javascript"} <= set(result.languages)
    statuses = {r.language: r.status for r in result.reports}
    assert statuses["move"] == "UNSCANNED"
    assert statuses["javascript"] == "SCANNED"
    assert statuses["solidity"] == "SCANNED"
    assert "big.sol" in result.oversized
    assert "loop" in result.skipped_dirs
    assert any("no scanner" in reason for reason in result.reasons)


def test_javascript_is_scanned(tmp_path: Path):
    (tmp_path / "f.js").write_text("function f() {}\n", encoding="utf-8")
    result = intake(tmp_path)
    assert result.status == "COMPLETE", result.to_dict()
    statuses = {r.language: r.status for r in result.reports}
    assert statuses["javascript"] == "SCANNED"


def test_typescript_is_scanned(tmp_path: Path):
    (tmp_path / "f.ts").write_text("const f = (): number => 1;\n", encoding="utf-8")
    result = intake(tmp_path)
    assert result.status == "COMPLETE", result.to_dict()
    statuses = {r.language: r.status for r in result.reports}
    assert statuses["typescript"] == "SCANNED"


def test_python_is_scanned(tmp_path: Path):
    (tmp_path / "f.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    result = intake(tmp_path)
    assert result.status == "COMPLETE", result.to_dict()
    statuses = {r.language: r.status for r in result.reports}
    assert statuses["python"] == "SCANNED"


def test_complete_when_only_a_scanned_language(tmp_path: Path):
    (tmp_path / "a.sol").write_text(SOLIDITY, encoding="utf-8")
    result = intake(tmp_path)
    assert result.status == "COMPLETE", result.to_dict()
    assert result.complete
    assert result.reports[0].language == "solidity"
    assert result.reports[0].units == 1


def test_empty_tree_is_not_clean(tmp_path: Path):
    result = intake(tmp_path)
    assert result.status == "EMPTY"
    assert not result.complete


def test_allow_unscanned_is_partial(tmp_path: Path):
    (tmp_path / "a.sol").write_text(SOLIDITY, encoding="utf-8")
    (tmp_path / "e.move").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    result = intake(tmp_path, allow_unscanned=("move",))
    assert result.status == "PARTIAL"
    statuses = {r.language: r.status for r in result.reports}
    assert statuses["move"] == "ALLOWED"


def test_binary_production_file_is_a_gap(tmp_path: Path):
    (tmp_path / "a.sol").write_text(SOLIDITY, encoding="utf-8")
    (tmp_path / "b.sol").write_bytes(b"\x00\x01\x02")
    result = intake(tmp_path)
    assert "b.sol" in result.binary
    assert result.status == "INCOMPLETE"


def test_oversized_production_file_is_a_gap(tmp_path: Path):
    (tmp_path / "a.sol").write_text(SOLIDITY, encoding="utf-8")
    (tmp_path / "big.sol").write_text("// " + "x" * 5_000, encoding="utf-8")
    result = intake(tmp_path, max_file_bytes=1_000)
    assert "big.sol" in result.oversized
    assert result.status == "INCOMPLETE"


def test_symlink_cycle_does_not_loop(tmp_path: Path):
    (tmp_path / "a.sol").write_text(SOLIDITY, encoding="utf-8")
    os.symlink(tmp_path, tmp_path / "loop")
    walk = walk_tree(tmp_path)
    assert "loop" in walk.skipped_dirs
    assert any(f.path == "a.sol" for f in walk.files)


def test_malformed_source_does_not_crash(tmp_path: Path):
    (tmp_path / "broken.sol").write_text(
        "contract {{{ this is not solidity at all \x00\x01", encoding="utf-8")
    result = intake(tmp_path)
    assert result.status in ("COMPLETE", "INCOMPLETE", "BLOCKED")


def test_detect_language_extension_and_content():
    assert detect_language("x.sol", "") == "solidity"
    assert detect_language("x.unknown", "pragma solidity 0.8.0;") == "solidity"
    assert detect_language("script", "#!/usr/bin/env python\n") == "python"
    assert detect_language("x.dat", "") == "unknown"


def test_cli_intake_exit_codes(tmp_path: Path):
    only_sol = tmp_path / "sol"
    only_sol.mkdir()
    (only_sol / "a.sol").write_text(SOLIDITY, encoding="utf-8")
    assert _run("intake", str(only_sol), "--json").returncode == 0

    mixed = tmp_path / "mixed"
    mixed.mkdir()
    (mixed / "a.sol").write_text(SOLIDITY, encoding="utf-8")
    (mixed / "e.move").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    result = _run("intake", str(mixed), "--json")
    assert result.returncode == 2
    payload = json.loads(result.stdout)
    assert payload["status"] == "INCOMPLETE"

    empty = tmp_path / "empty"
    empty.mkdir()
    assert _run("intake", str(empty), "--json").returncode == 2


def test_walk_tree_classifies_a_single_file(tmp_path: Path):
    path = tmp_path / "a.sol"
    path.write_text(SOLIDITY, encoding="utf-8")
    walk = walk_tree(path)
    assert len(walk.files) == 1
    assert walk.files[0].kind == "source"
    assert walk.files[0].language == "solidity"


def test_intake_on_a_single_file(tmp_path: Path):
    path = tmp_path / "a.sol"
    path.write_text(SOLIDITY, encoding="utf-8")
    assert intake(path).status == "COMPLETE"
    path.write_bytes(b"\x00\x01\x02contract Bad{}")
    assert intake(path).status == "INCOMPLETE"
