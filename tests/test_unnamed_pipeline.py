"""The relation stage runs from the pipeline and the hunt, and lifts to BOUND.

A relation is a lead about the model, never a finding: the stage is carried
beside the certifier's verdict and never upgrades it. ``--unnamed-execute``
replays the witness on the real source; ``BOUND`` requires the guarded twin to
reject the same sequence. JS/Python and single-contract Solidity replay are
implemented; a composed Solidity target, or a field whose slot is not provable,
is named ``UNEXECUTABLE``, never a silent clean.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from blackheart.pipeline import PipelineConfig, run_source_pipeline

JS_VULN = """\
export class Vault {
  constructor() { this.balances = {}; this.total = 0; }
  deposit(to, amount) { this.balances[to] += amount; this.total += amount; }
  withdraw(to, amount) { this.balances[to] -= amount; this.total -= amount; }
}
"""

JS_GUARD = """\
export class Vault {
  constructor() { this.balances = {}; this.total = 0; }
  deposit(to, amount) { this.balances[to] += amount; this.total += amount; }
  withdraw(to, amount) {
    if (this.balances[to] < amount) throw new Error("insufficient");
    this.balances[to] -= amount; this.total -= amount;
  }
}
"""


def _write(tmp_path: Path, name: str, text: str) -> str:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_pipeline_source_attaches_a_bound_relation(tmp_path):
    src = _write(tmp_path, "vault.js", JS_VULN)
    control = _write(tmp_path, "guard.js", JS_GUARD)
    result = run_source_pipeline(PipelineConfig(
        source_path=src, control_source=control,
        unnamed=True, unnamed_execute=True, write_finding=False))
    assert result.relations, "the relations stage did not run"
    assert result.relations["bounded"], result.relations.get("executions")
    assert any(stage.stage == "relations" for stage in result.stages)
    # The main verdict is independent: the relation is a lead, never an upgrade.
    assert result.status != "VERIFIED"


def test_hunt_source_lifts_a_relation_to_bound(tmp_path):
    src = _write(tmp_path, "vault.js", JS_VULN)
    control = _write(tmp_path, "guard.js", JS_GUARD)
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "hunt", "--source", src,
         "--control-source", control, "--unnamed", "--unnamed-execute", "--json",
         "--depth", "2", "--max-sequences", "3000", "--runs", "50",
         "--random-runs", "20"],
        capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr[-400:]
    payload = json.loads(proc.stdout)
    assert payload["relations"]["bounded"], payload["relations"].get("executions")


@pytest.mark.slow
def test_pipeline_source_relations_are_unexecutable_without_a_compiler():
    # Without a compiler the composition cannot be resolved, so every execution is
    # named UNEXECUTABLE -- never a silent clean. With a compiler the composition
    # is attempted (see the live composition test in test_relations_solidity.py).
    from blackheart.control import load_source_tree
    from blackheart.relations.solidity_compile import compile_layout

    if compile_layout(load_source_tree("tests/fixtures/solvency"),
                      "tests/fixtures/solvency").ok:
        pytest.skip("a compiler resolves the composition; the fallback refusal is not reached")
    result = run_source_pipeline(PipelineConfig(
        source_path="tests/fixtures/solvency", unnamed=True,
        unnamed_execute=True, write_finding=False))
    assert result.relations, "the relations stage did not run"
    executions = result.relations.get("executions") or {}
    assert executions and all(v == "UNEXECUTABLE" for v in executions.values())
