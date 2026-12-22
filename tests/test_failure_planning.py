"""Failure-directed planning: plan backwards from a refused guard, then prove it.

The fixture is a five-step gated lifecycle (``deposit -> openRound -> vote ->
finalize -> claim``). A forward search enumerates every operation, actor and
parameter value at every step, so inside a depth-4 budget it never reaches the
last gate; the planner reads the guard the model refused on and walks back.
"""

import os
import subprocess
import sys
from pathlib import Path

from blackheart.discovery.certify import (
    certify_exhaustive, certify_path, certify_planned,
)
from blackheart.discovery.certify import _boundary_values as domain_values
from blackheart.discovery.planner import plan_to_violation
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize
from blackheart.pipeline import PipelineConfig, run_source_pipeline

HERE = Path(__file__).parent / "fixtures" / "gated"
ROOT = Path(__file__).parent.parent


def _env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    return env


def _target(name):
    path = HERE / f"{name}.sol"
    contracts = [c for c in scan_source(path.read_text(), str(path))
                 if c.kind == "contract"]
    target, _ = synthesize(contracts[0])
    return target


def test_the_planner_reaches_a_five_step_lifecycle_a_forward_budget_cannot():
    target = _target("VulnerableGated")
    # The forward search is complete within its bound and still misses: the
    # chain is five specific branches out of hundreds per step.
    forward = certify_exhaustive(target, max_depth=4, max_states=20_000)
    assert forward.proven is False

    cert = certify_planned(target, goals=("claim",), max_depth=6)
    assert cert.proven is True
    assert cert.invariant_id
    assert len(cert.witness) >= 4
    assert cert.witness[-1].action == "claim"


def test_the_planned_witness_reproduces_and_the_guarded_twin_is_not_proven():
    vulnerable = _target("VulnerableGated")
    guarded = _target("GuardedGated")

    good = certify_planned(vulnerable, goals=("claim",), max_depth=6)
    assert good.proven is True
    # The certificate is a reproduction, not a plan: re-running it holds.
    assert certify_path(vulnerable, good.witness,
                        invariant_id=good.invariant_id).proven

    twin = certify_planned(guarded, goals=("claim",), max_depth=6)
    assert twin.proven is False
    assert twin.witness == []
    assert "not a proof" in twin.reason


def test_the_planner_names_only_operations_and_plausible_parameter_values():
    target = _target("VulnerableGated")
    domains = {op.name: op.param_domain for op in target.ops()}
    plan = plan_to_violation(target, goals=("claim",), max_depth=6)
    assert plan.found is True
    for step in plan.steps:
        assert step.action in domains
        for name, value in step.params.items():
            assert name in domains[step.action], f"{step.action} has no {name}"
            # The plausible set is the declared sample plus the non-negative
            # integers up to its maximum (``certify._boundary_values``): 0 is a
            # legitimate input a contract accepts, and where rounding lives.
            plausible = set(domain_values(domains[step.action][name]))
            assert value in plausible, (
                f"{step.action}.{name}={value!r} is outside the plausible set")


def test_a_miss_reports_the_bound_and_claims_nothing():
    guarded = _target("GuardedGated")
    plan = plan_to_violation(guarded, goals=("claim",), max_depth=6,
                             attempts_cap=2_000)
    assert plan.found is False
    assert plan.steps == []
    assert plan.invariant == ""
    assert "not a proof" in plan.reason
    assert plan.attempts > 0


def test_certify_planned_carries_the_bound_it_used():
    cert = certify_planned(_target("VulnerableGated"), goals=("claim",),
                           max_depth=6, attempts_cap=20_000)
    assert cert.proven is True
    assert cert.bound["max_depth"] == 6
    assert cert.bound["goal"] == "claim"
    assert "planned" in cert.reason


def test_the_pipeline_escalates_a_bounded_negative_to_planning(tmp_path):
    path = HERE / "VulnerableGated.sol"
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path),
        contract_name="VulnerableGated",
        max_depth=3,
        plan=True,
        plan_goals=("claim",),
        plan_depth=6,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status in ("REPRODUCED", "STRONGLY_SUPPORTED"), result.to_dict()
    assert result.plan["proven"] is True
    assert any(stage.stage == "plan" and stage.status == "CERTIFIED"
               for stage in result.stages)


def test_the_pipeline_does_not_plan_unless_asked(tmp_path):
    path = HERE / "VulnerableGated.sol"
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path),
        contract_name="VulnerableGated",
        max_depth=3,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.plan == {}
    assert not any(stage.stage == "plan" for stage in result.stages)


def test_the_solve_command_reports_the_plan_and_its_bound():
    """``blackheart solve`` is the operator's entry point to the planner.

    A proven plan exits 0 and prints its steps; an unproven one exits 2 with the
    bound that stopped it, never a clean verdict.
    """
    proven = subprocess.run(
        [sys.executable, "-m", "blackheart", "solve",
         "--source", str(HERE / "VulnerableGated.sol"),
         "--contract", "VulnerableGated",
         "--goal", "claim", "--depth", "6"],
        capture_output=True, text=True, timeout=300, env=_env())
    assert proven.returncode == 0, proven.stderr
    assert "CERTIFIED" in proven.stdout
    assert "claim(" in proven.stdout

    # A budget too small to find the plan is a bounded miss: exit 2, and the
    # output names the bound instead of claiming the target is clean.
    missed = subprocess.run(
        [sys.executable, "-m", "blackheart", "solve",
         "--source", str(HERE / "VulnerableGated.sol"),
         "--contract", "VulnerableGated",
         "--goal", "claim", "--attempts", "2"],
        capture_output=True, text=True, timeout=300, env=_env())
    assert missed.returncode == 2
    assert "NO PLAN" in missed.stdout
    assert "not a proof" in missed.stdout


def test_a_plan_records_why_each_goal_was_refused_and_which_flippers_could_help():
    # A "no plan" must name *why*, not only that the budget ran out: the guard
    # the goal refused on from the initial state, and the operations that write
    # what it reads. Without that, an operator cannot tell an unreachable goal
    # (the flippers themselves refuse) from one merely beyond the budget.
    target = _target("VulnerableGated")
    plan = plan_to_violation(target, goals=("claim",), max_depth=6,
                             attempts_cap=2_000)
    claim = next(d for d in plan.diagnostics if d["goal"] == "claim")
    assert claim["accepted_first"] is False
    assert "claim" in claim["refused"]
    assert claim["flippers"]

    # The certificate carries the same diagnosis, so the pipeline's plan stage
    # reports it beside the verdict.
    cert = certify_planned(target, goals=("claim",), max_depth=6)
    assert any(d["goal"] == "claim" for d in cert.diagnostics)
    assert "diagnostics" in cert.to_dict()


def test_a_guarded_twin_diagnoses_its_flippers_that_refuse():
    # On the guarded twin the plan is a miss; the diagnosis names the flippers
    # the planner tried and the guard each of them refused on -- the honest
    # record of a bounded miss.
    target = _target("GuardedGated")
    plan = plan_to_violation(target, goals=("claim",), max_depth=6,
                             attempts_cap=2_000)
    assert plan.found is False
    assert plan.diagnostics
    for entry in plan.diagnostics:
        assert set(entry) >= {"goal", "accepted_first", "refused", "flippers",
                              "flippers_refuse"}


def test_the_pursuit_escalates_a_complete_negative_to_planning():
    """The loop that refuses a terminal negative plans before it widens.

    A round can be *complete* at its bound and still miss a longer lifecycle, and
    the next enumeration depth costs exponentially more for the same answer. The
    pursuit escalates that round to the planner, which is what turns this
    fixture's clean round into a witness.
    """
    from blackheart.pursuit import pursue

    result = pursue(str(HERE), rounds=1, depth=2, budget_seconds=120)
    assert result.status in ("REPRODUCED", "CERTIFIED_LEAD"), result.to_dict()
    assert any("planned backwards" in r.note for r in result.rounds), [
        r.to_dict() for r in result.rounds]


def test_the_pursuit_escalation_leaves_a_guarded_twin_clean():
    """The same escalation runs on the twin and proves nothing: precision, not noise."""
    from blackheart.pursuit import pursue

    result = pursue(str(HERE / "GuardedGated.sol"), contract="GuardedGated",
                    rounds=1, depth=2, budget_seconds=120)
    assert result.status not in ("REPRODUCED", "CERTIFIED_LEAD"), result.to_dict()
    assert any("planned backwards" in r.note for r in result.rounds), [
        r.to_dict() for r in result.rounds]


def test_a_plan_miss_names_the_wall_it_hit(tmp_path: Path) -> None:
    """An unproven plan reports *why*, not only that the budget ran out.

    "NO PLAN" alone cannot distinguish a model gap from a bound, so the render
    carries the diagnosis the planner already computes: the goal's refused
    guard and the flippers that refuse in turn.
    """
    import subprocess
    import sys

    source = Path(__file__).parent / "fixtures" / "solvency"
    result = subprocess.run(
        [sys.executable, "-m", "blackheart", "solve", "--source", str(source),
         "--contract", "VulnerableBank", "--depth", "1", "--attempts", "5",
         "--budget", "30"],
        capture_output=True, text=True, timeout=300)
    assert result.returncode in (0, 2), result.stderr[-600:]
    # A plan must actually have been *attempted*: the source path once dropped
    # ``config.plan`` entirely, so ``solve --source`` printed "no plan was
    # attempted" and a bounded negative looked like the end of the investigation.
    assert "no plan was attempted" not in result.stdout, result.stdout[-600:]
    if result.returncode == 2:
        assert "NO PLAN" in result.stdout
        assert "goal" in result.stdout or "flipper" in result.stdout or "budget" in result.stdout


def test_the_source_path_plans_end_to_end():
    """`solve --source` renders a certified plan and states its assumption."""
    import subprocess
    import sys

    source = Path(__file__).parent / "fixtures" / "planner_actors"
    result = subprocess.run(
        [sys.executable, "-m", "blackheart", "solve", "--source", str(source),
         "--contract", "RoundVault", "--goal", "execute", "--depth", "5",
         "--attempts", "20000"],
        capture_output=True, text=True, timeout=900)
    assert result.returncode == 0, (result.stdout[-1200:], result.stderr[-600:])
    assert "CERTIFIED" in result.stdout
    assert "assumption:" in result.stdout, result.stdout[-800:]
    assert "execute(" in result.stdout
