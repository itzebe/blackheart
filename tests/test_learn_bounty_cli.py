"""The operator's command, end to end: real ledgers in, lessons out.

The module tests pin the rules; this pins the interface an operator actually
runs -- a scoreboard ledger and a findings repository on disk, and the JSON the
command prints.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "blackheart", *args],
                          cwd=ROOT, capture_output=True, text=True, timeout=180)


def test_learn_bounty_reads_a_real_ledger_and_writes_the_order(tmp_path):
    from blackheart.findings import FindingRecord, FindingRepository
    from blackheart.scoreboard import Scoreboard

    findings_root = tmp_path / "findings"
    repo = FindingRepository(findings_root)
    for i in range(3):
        repo.add(FindingRecord(finding_id=f"f{i}", title=f"reentrancy {i}",
                               target="Vault.sol", category="reentrancy"))
    events_root = tmp_path / "scoreboard"
    board = Scoreboard(events_root)
    board.record("f0", "acme", "PAID", amount=5000.0)
    board.record("f1", "acme", "ACCEPTED")
    board.record("f2", "acme", "DUPLICATE")

    lessons_path = tmp_path / "lessons.json"
    proc = _run("learn", "bounty", "--events", str(events_root),
                "--findings", str(findings_root), "--write", str(lessons_path),
                "--json")
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["decided"] == 3
    assert payload["by_category"][0]["key"] == "reentrancy"
    assert payload["by_category"][0]["paid"] == 1
    assert payload["class_prior"]["reentrancy"] > 1.0
    assert {"program": "acme", "category": "reentrancy"} in payload["crowded"]
    assert payload["strategy_order"]                      # every strategy, ordered
    written = json.loads(lessons_path.read_text())
    assert written["strategy_order"] == payload["strategy_order"]


def test_learn_bounty_on_an_empty_ledger_says_so_and_exits_zero(tmp_path):
    proc = _run("learn", "bounty", "--events", str(tmp_path / "none"),
                "--findings", str(tmp_path / "none"),
                "--write", str(tmp_path / "lessons.json"))
    assert proc.returncode == 0, proc.stderr
    assert "nothing is learned from an empty ledger" in proc.stdout
