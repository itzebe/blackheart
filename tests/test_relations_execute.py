"""A broken relation is a lead until it runs on the real source.

``unnamed --execute`` replays the witness on the actual JS/TS or Python class, or
a single-contract Solidity target, and evaluates the relation with the engine's
own predicate against the guarded twin.
``BOUND`` is claimed only when the real target broke the relation **and** the
guarded twin rejected the same sequence; every other outcome names its reason.

The fixtures also pin the model-fidelity fix that makes the class reachable: the
JS/Python ledger model used to invent an underflow guard the source does not
have, so an overdraft was invisible (a silent false negative). It no longer does.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from blackheart.ingest.source_model import derive_model_target
from blackheart.relations import investigate
from blackheart.relations.discover import Relation
from blackheart.relations.execute import execute_relations
from blackheart.relations.unnamed import UnnamedReport, UnnamedVerdict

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

PY_VULN = """\
class Vault:
    def __init__(self):
        self.balances = {}
        self.total = 0
    def deposit(self, to, amount):
        self.balances[to] += amount
        self.total += amount
    def withdraw(self, to, amount):
        self.balances[to] -= amount
        self.total -= amount
"""

PY_GUARD = """\
class Vault:
    def __init__(self):
        self.balances = {}
        self.total = 0
    def deposit(self, to, amount):
        self.balances[to] += amount
        self.total += amount
    def withdraw(self, to, amount):
        if self.balances[to] < amount:
            raise ValueError("insufficient")
        self.balances[to] -= amount
        self.total -= amount
"""


def _write(tmp_path: Path, name: str, text: str) -> str:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def _investigate(src: str, control: str = ""):
    control_target = derive_model_target(control).target if control else None
    return investigate(path=src, control=control_target)


def _broken(report) -> list:
    return [v for v in report.verdicts if v.status != "HOLDS"]


def test_the_model_now_sees_the_overdraft_it_used_to_hide(tmp_path):
    src = _write(tmp_path, "vault.js", JS_VULN)
    report = _investigate(src, _write(tmp_path, "guard.js", JS_GUARD))
    broken = _broken(report)
    assert broken, "the overdraft relation was not generated or not broken"
    assert any(v.relation.kind == "nonneg" and "balances" in v.relation.fields[0]
               for v in broken), [v.relation.rel_id for v in broken]


def test_js_relation_lifts_to_bound_on_the_real_source(tmp_path):
    src = _write(tmp_path, "vault.js", JS_VULN)
    control = _write(tmp_path, "guard.js", JS_GUARD)
    report = _investigate(src, control)
    broken = _broken(report)
    assert broken
    execute_relations(report, source=src, control_source=control)
    assert report.bounded, [v.execution for v in broken]
    assert all(v.execution == "BOUND" for v in broken)


def test_python_relation_lifts_to_bound_on_the_real_source(tmp_path):
    src = _write(tmp_path, "vault.py", PY_VULN)
    control = _write(tmp_path, "guard.py", PY_GUARD)
    report = _investigate(src, control)
    broken = _broken(report)
    assert broken
    execute_relations(report, source=src, control_source=control)
    assert report.bounded
    assert all(v.execution == "BOUND" for v in broken)


def test_without_a_guarded_twin_it_is_reproduced_but_uncontrolled(tmp_path):
    src = _write(tmp_path, "vault.js", JS_VULN)
    report = _investigate(src)
    broken = _broken(report)
    assert broken
    execute_relations(report, source=src)
    assert not report.bounded
    assert all(v.execution == "REPRODUCED_UNCONTROLLED" for v in broken)


def test_a_control_that_also_breaks_is_unsound(tmp_path):
    src = _write(tmp_path, "vault.py", PY_VULN)
    report = _investigate(src, src)
    broken = _broken(report)
    assert broken
    execute_relations(report, source=src, control_source=src)
    assert not report.bounded
    assert all(v.execution == "CONTROL_UNSOUND" for v in broken)


def test_a_guarded_target_breaks_nothing(tmp_path):
    src = _write(tmp_path, "guard.js", JS_GUARD)
    report = _investigate(src)
    report = execute_relations(report, source=src)
    assert report.verdict == "NO_RELATION_BROKEN"
    assert not report.bounded


def test_a_solidity_field_this_harness_cannot_read_is_unexecutable(tmp_path):
    # A string field is not a number, so the compiler layout does not place it
    # and the harness refuses before it runs rather than read a storage word.
    sol = _write(tmp_path, "X.sol", "pragma solidity ^0.8.0;\n"
                 "contract X { string public label; function f() public {} }\n")
    relation = Relation("nonneg:X.label", "nonneg", ("X.label",),
                        "`label` never goes negative")
    verdict = UnnamedVerdict(relation=relation, status="UNNAMED",
                             steps=({"action": "X.f", "actor": "attacker",
                                     "params": {}},))
    report = UnnamedReport(target="X", language="solidity", verdicts=[verdict])
    execute_relations(report, source=sol)
    assert verdict.execution == "UNEXECUTABLE"
    # The compiler path says "cannot be placed"; the no-compiler fallback says
    # the slot "is not provable". Both name the field and refuse, never read it.
    assert "label" in verdict.execution_detail
    assert not report.bounded


def test_cli_execute_exit_codes(tmp_path):
    src = _write(tmp_path, "vault.js", JS_VULN)
    control = _write(tmp_path, "guard.js", JS_GUARD)
    base = [sys.executable, "-m", "blackheart", "unnamed", "--source", src,
            "--execute", "--json"]

    bounded = subprocess.run(base + ["--control-source", control],
                             capture_output=True, text=True, timeout=120)
    assert bounded.returncode == 0, bounded.stderr[-400:]
    payload = __import__("json").loads(bounded.stdout)
    assert payload["bounded"], payload.get("executions")

    uncontrolled = subprocess.run(base, capture_output=True, text=True, timeout=120)
    assert uncontrolled.returncode == 1, uncontrolled.stderr[-400:]

    missing_source = subprocess.run(
        [sys.executable, "-m", "blackheart", "unnamed", "--execute"],
        capture_output=True, text=True, timeout=120)
    assert missing_source.returncode == 2
