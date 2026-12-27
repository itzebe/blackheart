"""Novelty pipeline: promote an UNNAMED broken relation into a class record + plan.

The load-bearing properties:

* a relation the target breaks, its invariants do not express, and a control holds
  is promoted to a durable class record (status UNNAMED, with its oracle/witness);
* the scaffold it writes is valid Python and is *skipped*, never a fake pass;
* promotion is deterministic and never touches the registry or coverage;
* the whole thing runs from the `unnamed --promote` CLI end-to-end.
"""

import json
import subprocess
import sys
from pathlib import Path

from blackheart.invariants.registry import make_target
from blackheart.relations import investigate
from blackheart.relations.promote import PROMOTABLE, promote

ROOT = Path(__file__).resolve().parents[1]


def _report():
    # liveness-dos is broken once a victim donates; the guarded twin holds it and
    # the target's own invariants do not express it -> UNNAMED.
    return investigate(target=make_target("liveness-dos"),
                       control=make_target("liveness-dos-guarded"), depth=3)


def test_promote_writes_a_record_and_a_valid_skipped_scaffold(tmp_path: Path):
    report = _report()
    assert report.unnamed, "no UNNAMED relation to promote"
    written = promote(report, str(tmp_path))
    assert written, "nothing promoted"
    record = written[0]
    assert record["status"] == "UNNAMED"
    assert record["kind"] == "liveness"
    assert record["rel_id"] and record["id"]
    assert record["oracle"].startswith("control:")

    on_disk = json.loads((tmp_path / f"{record['id']}.json").read_text(encoding="utf-8"))
    assert on_disk["rel_id"] == record["rel_id"]
    assert on_disk["witness"] == record["witness"]

    scaffold = (tmp_path / f"test_class_{record['id']}.py").read_text(encoding="utf-8")
    assert "pytest.skip" in scaffold
    assert record["id"] in scaffold
    # A scaffold must be valid Python.
    compile(scaffold, "scaffold", "exec")


def test_only_unnamed_relations_are_promoted():
    # DECLARED/NAMED are already modelled or declared; UNVERIFIED/BLIND have no
    # oracle. Only UNNAMED is a new class.
    assert PROMOTABLE == ("UNNAMED",)


def test_promotion_is_deterministic(tmp_path: Path):
    first = promote(_report(), str(tmp_path / "a"))
    second = promote(_report(), str(tmp_path / "b"))
    assert {r["id"] for r in first} == {r["id"] for r in second}


def test_unnamed_cli_promotes_end_to_end(tmp_path: Path):
    result = subprocess.run(
        [sys.executable, "-m", "blackheart", "unnamed", "--pair", "liveness-dos",
         "--promote", str(tmp_path), "--json"],
        cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    records = list(tmp_path.glob("*.json"))
    assert records, "the CLI wrote no class record"
    payload = json.loads(records[0].read_text(encoding="utf-8"))
    assert payload["status"] == "UNNAMED"
    assert "promoted" in result.stdout
