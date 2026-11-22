"""The closure surface is reachable from the CLI, not only the Python API."""

from __future__ import annotations

import json
import subprocess
import sys


def run(*args):
    return subprocess.run([sys.executable, "-m", "blackheart", *args],
                          capture_output=True, text=True, timeout=120)


def test_market_is_priced_from_the_cli():
    proc = run("closure", "market", "--pool-in", "1000000000000000000",
               "--pool-out", "1000000000000000000", "--victim", "100000000000000000",
               "--attacker", "10000000000000000")
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert "gross_profit" in payload
    assert "victim_loss" in payload


def test_bytecode_witness_is_replayed_from_the_cli(tmp_path):
    runtime = tmp_path / "runtime.hex"
    runtime.write_text("0x60006000fd", encoding="utf-8")
    witness = tmp_path / "witness.json"
    witness.write_text('{"_halt":"revert"}', encoding="utf-8")
    proc = run("closure", "bytecode", "--runtime", str(runtime),
               "--witness", str(witness))
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["status"] == "VERIFIED"


def test_corpus_add_and_verify_from_the_cli(tmp_path):
    path = tmp_path / "corpus.jsonl"
    proc = run("closure", "corpus", "--path", str(path),
               "--add", '{"target":"A"}', "--verdict", "PASS")
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["new"] is True
    proc = run("closure", "corpus", "--path", str(path), "--verify")
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["ok"] is True
