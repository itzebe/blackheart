"""A deep witness is *solved*, not enumerated: depth 6 cannot reach a 13-step bug.

The certifier enumerates every sequence up to a depth, so a bug that needs twelve
ordered steps is out of reach at depth six. The SMT escalation runs the symbolic
executor at a deeper bound and returns one honest verdict -- a witness, a
truncation, an ``UNKNOWN``, or a bounded ``UNSAT`` -- never a clean negative.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time

from blackheart.assurance.bmc import SAT, TRUNCATED, UNSAT, bmc
from blackheart.symbolic import Const, SymOp, Var, ge, le
from blackheart.symbolic.smt import smt_available, use_smt

TICKS = 12
INVARIANT = le(Var("debt"), Var("collateral"))


def _ops(*, guarded: bool = False) -> list[SymOp]:
    """Twelve ticks unlock ``liquidate``; it seizes collateral and (un)leaves debt."""
    effects: list[tuple] = [("require", None, ge(Var("epochs"), Const(TICKS))),
                            ("sub", "collateral", Const(5))]
    if guarded:
        effects.append(("sub", "debt", Const(5)))
    return [
        SymOp("tick", effects=(("add", "epochs", Const(1)),), actors=("attacker",)),
        SymOp("liquidate", effects=tuple(effects), actors=("attacker",)),
    ]


def _run(depth: int, *, guarded: bool = False, max_paths: int = 200_000):
    kwargs = dict(domains={}, initial={"epochs": 0, "debt": 10, "collateral": 10},
                  depth=depth, max_paths=max_paths)
    if smt_available():
        with use_smt():
            return bmc(_ops(guarded=guarded), INVARIANT, **kwargs)
    return bmc(_ops(guarded=guarded), INVARIANT, **kwargs)


def test_depth_six_cannot_reach_a_thirteen_step_bug():
    result = _run(6)
    assert result.verdict != SAT
    assert result.witness is None


def test_depth_thirteen_solves_the_witness():
    result = _run(13)
    assert result.verdict == SAT, result.line()
    assert result.solver in ("z3", "builtin")
    sequence = result.witness["sequence"]
    assert len(sequence) == 13, sequence
    assert sequence[-1].startswith("liquidate"), sequence[-3:]
    assert sum(1 for step in sequence if step.startswith("tick")) == TICKS


def test_the_guarded_twin_has_no_witness():
    result = _run(14, guarded=True)
    assert result.verdict != SAT, result.line()
    assert result.verdict in (UNSAT, TRUNCATED)


def test_a_tiny_path_budget_is_truncated_not_clean():
    result = _run(13, max_paths=1)
    assert result.verdict == TRUNCATED
    assert "next action" in result.reason


def test_a_wall_clock_deadline_is_a_truncation_not_a_hang():
    """A path budget is not a time budget: one deep path can take seconds.

    An unbounded symbolic walk turned a four-operation fixture into a 15-minute
    `solve` run. An expired deadline stops the walk and reports the same honest
    `TRUNCATED` a path budget produces -- never a clean negative.
    """
    outcome = bmc(_ops(), INVARIANT,
                  domains={}, initial={"epochs": 0, "debt": 10, "collateral": 10},
                  depth=TICKS + 2, max_paths=200_000,
                  deadline=time.monotonic() - 1)
    assert outcome.verdict == TRUNCATED, outcome
    assert outcome.bound.get("stopped_by") == "deadline"
    assert "wall-clock deadline" in outcome.reason
    assert "not a negative" in outcome.reason


def test_a_bounded_unsat_prints_its_bound_and_never_says_safe():
    result = _run(6)
    assert result.verdict == UNSAT
    assert "bounded claim" in result.reason
    assert result.bound["max_depth"] == 6


# The same shape as a declarative JSON spec, so the CLI path is exercised too.
SPEC = {
    "initial": {"epochs": 0, "debt": 10, "collateral": 10},
    "ops": [
        {"name": "tick", "actors": ["attacker"],
         "effects": [["add", "epochs", 1]]},
        {"name": "liquidate", "actors": ["attacker"],
         "effects": [["require", "", ["ge", ["var", "epochs"], ["const", 12]]],
                     ["sub", "collateral", ["const", 5]]]},
    ],
    "invariant": ["le", ["var", "debt"], ["var", "collateral"]],
}


def _cli(tmp_path, depth):
    path = tmp_path / "spec.json"
    path.write_text(json.dumps(SPEC), encoding="utf-8")
    return subprocess.run(
        [sys.executable, "-m", "blackheart", "assure", "bmc",
         "--spec", str(path), "--depth", str(depth), "--json"],
        capture_output=True, text=True, timeout=180)


def test_the_cli_solves_the_deep_spec_and_exits_zero(tmp_path):
    proc = _cli(tmp_path, 13)
    assert proc.returncode == 0, proc.stderr[-400:]
    payload = json.loads(proc.stdout)
    assert payload["verdict"] == "SAT"
    assert payload["solver"] in ("z3", "builtin")
    assert payload["witness"]["sequence"][-1] == "liquidate(attacker)"


def test_the_cli_exits_two_at_the_shallow_depth(tmp_path):
    proc = _cli(tmp_path, 6)
    assert proc.returncode == 2, (proc.returncode, proc.stderr[-300:])
    payload = json.loads(proc.stdout)
    assert payload["verdict"] == "UNSAT"
    assert "bounded claim" in payload["reason"]


def test_an_undecided_guard_is_named_not_only_counted():
    """A count alone sent the operator hunting a solver bug."""
    from blackheart.symbolic.expr import Bin, Const, Var
    from blackheart.symbolic.executor import execute, from_op_models
    from blackheart.ingest.solidity import scan_source
    from blackheart.ingest.synthesize import synthesize

    target, _ = synthesize(scan_source("""
pragma solidity 0.8.20;
contract Owned {
    address public owner;
    mapping(address => uint256) public m;
    function poke() external { require(msg.sender == owner); m[msg.sender] = 1; }
}
""", "Owned.sol")[0])
    ops, unsupported = from_op_models(target.op_models(), state_names=("owner", "m"))
    assert not unsupported, unsupported
    result = execute(ops, invariant=Bin(">=", Const(1), Const(0)),
                     domains={}, initial={}, max_depth=2, max_paths=20)
    assert result.unknown >= 1, result.unknown
    assert result.unknown_guards, "an undecided guard must be named"
