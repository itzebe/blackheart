"""Acceptance bar for model synthesis.

The claim this module makes is narrow and must be tested narrowly: from a
contract surface it builds a model whose operations are the contract's own
functions, and the existing certifier can then discriminate a vulnerable
contract from its guarded twin. It must also stay honest -- an operation it
cannot interpret must not move state, and a clean result must be phrased as a
bound, never as proof.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import interpret, synthesize

VULNERABLE = """
pragma solidity 0.8.20;
contract Bank {
    address public owner;
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balances[msg.sender] += amount;
        totalSupply += amount;
    }
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount);
        balances[msg.sender] -= amount;
        totalSupply -= amount;
    }
    function setOwner(address who) external { owner = who; }
    function rescue(address to) external {
        require(msg.sender == owner);
        balances[to] = totalSupply;
    }
}
"""

GUARDED = VULNERABLE.replace(
    "function setOwner(address who) external { owner = who; }",
    "modifier onlyOwner() { require(msg.sender == owner); _; }\n"
    "    function setOwner(address who) external onlyOwner { owner = who; }",
)


def _contract(src: str):
    return scan_source(src, "Bank.sol")[0]


def _certify(src: str, depth: int = 3):
    target, report = synthesize(_contract(src))
    return target, report, certify(target, CertifyConfig(max_depth=depth, price_findings=False))


# --------------------------------------------------------------------------- #
# The discrimination that makes the model worth having
# --------------------------------------------------------------------------- #

def test_vulnerable_contract_is_broken_within_depth_three():
    _, _, cert = _certify(VULNERABLE)
    assert cert.broke, cert.verdict_line()
    sequence = cert.violations[0]["minimal_sequence"]
    actions = [step["action"] for step in sequence]
    assert "setOwner" in actions and "rescue" in actions


def test_guarded_twin_is_clean_to_the_same_depth():
    _, _, cert = _certify(GUARDED)
    assert not cert.broke, cert.verdict_line()
    assert "CERTIFIED CLEAN" in cert.verdict_line()


def test_the_counterexample_is_an_unprivileged_actor():
    _, _, cert = _certify(VULNERABLE)
    actors = {step["actor"] for step in cert.violations[0]["minimal_sequence"]}
    assert actors <= {"attacker", "victim"}
    assert "admin" not in actors


# --------------------------------------------------------------------------- #
# Honesty: unmodelled work is not simulated
# --------------------------------------------------------------------------- #

UNMODELLED = """
pragma solidity 0.8.20;
contract Opaque {
    uint256 public total;
    function bump() external {
        for (uint256 i = 0; i < total; i++) { total += 1; }
    }
}
"""


def test_unmodelled_operation_is_flagged_and_does_not_move_state():
    target, report = synthesize(_contract(UNMODELLED))
    assert "bump" in report.unmodelled_ops
    assert report.unmodelled_statements
    state = target.reset()
    target.step(state, "bump", "attacker", {})
    assert state["total"] == 0


def test_report_says_when_nothing_could_be_modelled():
    _, report = synthesize(_contract("contract Empty { uint256 public x; }"))
    assert report.invariants == ()
    assert any("no conservation invariant" in note for note in report.notes)


# --------------------------------------------------------------------------- #
# Guards, domains and invariants
# --------------------------------------------------------------------------- #

def test_only_modifier_becomes_an_owner_guard():
    func = next(f for f in _contract(GUARDED).functions if f.name == "setOwner")
    model = interpret(func, "owner")
    assert model.guard_text and "msg.sender == owner" in model.guard_text[0]


def test_parameter_domains_are_typed_not_blanket():
    target, _ = synthesize(_contract(VULNERABLE))
    domains = {op.name: op.param_domain for op in target.ops()}
    assert domains["deposit"]["amount"] == [0, 1, 2, 100]
    assert domains["setOwner"]["who"] == ["attacker", "victim", "admin"]


def test_conservation_invariant_is_derived():
    _, report = synthesize(_contract(VULNERABLE))
    assert "conservation:balances-totalSupply" in report.invariants


def test_model_only_uses_unprivileged_actors():
    target, _ = synthesize(_contract(VULNERABLE))
    for op in target.ops():
        assert op.actors == ["attacker", "victim"]


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def test_cli_synthesize_reports_a_broken_model(tmp_path):
    target = tmp_path / "Bank.sol"
    target.write_text(VULNERABLE)
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "ingest", str(target), "--synthesize", "--json"],
        capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["synthesis"][0]["broke"] is True
    assert payload["synthesis"][0]["modelled_ops"]


def _loop_function(body: str):
    from blackheart.ingest.solidity import FunctionSurface

    return FunctionSurface(contract="C", name="f", signature="f()",
                           visibility="external", mutability="nonpayable",
                           modifiers=(), params=(), body=body, line=1)


def test_a_bounded_loop_is_unrolled_into_its_effects():
    model = interpret(_loop_function(
        "for (uint i = 0; i < 3; i++) { balances[msg.sender] += 1; }"), "owner")
    assert model.modelled
    assert len(model.effects) == 3


def test_an_out_of_bound_loop_stays_unmodelled():
    model = interpret(_loop_function(
        "for (uint i = 0; i < 100; i++) { balances[msg.sender] += 1; }"), "owner")
    assert not model.modelled


def test_a_loop_that_reads_its_index_stays_unmodelled():
    model = interpret(_loop_function(
        "for (uint i = 0; i < 3; i++) { balances[msg.sender] += i; }"), "owner")
    assert not model.modelled


def test_cli_symbolic_reachability_finds_the_guarded_path(tmp_path):
    target = tmp_path / "Bank.sol"
    target.write_text(VULNERABLE)
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "ingest", str(target),
         "--synthesize", "--symbolic", "--json"],
        capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    item = payload["symbolic_reachability"][0]
    assert "setOwner" in item["reachable"]
    assert "rescue" in item["reachable"]
    assert item["reachable"]["rescue"]["sequence"][0].startswith("setOwner")


def test_symbolic_output_is_opt_in(tmp_path):
    target = tmp_path / "Bank.sol"
    target.write_text(VULNERABLE)
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "ingest", str(target),
         "--synthesize", "--json"],
        capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    assert "symbolic_reachability" not in json.loads(proc.stdout)


WIDE = """
pragma solidity 0.8.20;
contract Wide {
    uint256 public x;
    uint256 public y;
    function math(uint256 a) external {
        x *= 2;
        x += a;
        x++;
        if (a > 1) { y = 5; } else { y = 7; }
    }
    function clear() external { delete y; }
    function guarded(uint256 a) external {
        if (a > 0) { x = 9; require(a < 5); }
    }
}
"""


def test_compound_assignment_unary_delete_and_branches_are_modelled():
    target, report = synthesize(_contract(WIDE))
    assert set(report.modelled_ops) == {"math", "clear", "guarded"}
    state = target.reset()
    target.step(state, "math", "attacker", {"a": 3})
    assert state["x"] == 4  # 0 * 2 + 3 + 1
    assert state["y"] == 5
    target.step(state, "clear", "attacker", {})
    assert state["y"] == 0


def test_a_conditional_require_reverts_the_whole_call_atomically():
    target, _ = synthesize(_contract(WIDE))
    state = target.reset()
    target.step(state, "guarded", "attacker", {"a": 6})
    assert state["x"] == 0  # the branch's require failed; no half-applied write
    target.step(state, "guarded", "attacker", {"a": 2})
    assert state["x"] == 9
