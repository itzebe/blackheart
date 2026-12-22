"""A gate that is a relation among the model's own inputs must be openable.

``fund`` requires ``block.timestamp < deadline && msg.value > 0`` -- a value, a
clock reading and a deployment value together. The planner visits a bounded
prefix of the declared combinations, and a one-axis sweep from the all-minimum
corner holds one of them at a time, so the flipper refused and the goal was
unreachable for a reason unrelated to the code. The input dimensions are crossed
first, which is what makes the flipper apply.
"""

from pathlib import Path

from blackheart.discovery.certify import certify_path, certify_planned
from blackheart.discovery.planner import _goal_param_sets, plan_to_violation
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

HERE = Path(__file__).parent / "fixtures" / "input_gate"


def _target():
    path = HERE / "InputGate.sol"
    contracts = [c for c in scan_source(path.read_text(), str(path))
                 if c.kind == "contract"]
    target, report = synthesize(contracts[0])
    coverage = report.model_coverage
    assert coverage.get("complete") is True, coverage
    return target


def _funds(target, params) -> bool:
    state = target.reset()
    target.step(state, "fund", "attacker", params)
    return bool((state.get("balances") or {}).get("attacker"))


def test_a_flipper_offers_a_combination_that_opens_its_gate():
    target = _target()
    op = next(s for s in target.ops() if s.name == "fund")
    sets = _goal_param_sets(op, cap=16)
    assert any(_funds(target, params) for params in sets), (
        "no declared combination satisfies now < deadline && msg.value > 0")


def test_the_planner_finds_and_certifies_the_gated_chain():
    target = _target()
    plan = plan_to_violation(target, goals=("payout",), max_depth=4,
                             attempts_cap=5_000)
    assert plan.found is True
    assert plan.invariant == "ether:solvency:balances"
    assert [step.action for step in plan.steps] == ["fund", "payout"]

    cert = certify_planned(target, goals=("payout",), max_depth=4)
    assert cert.proven is True
    assert cert.invariant_id == "ether:solvency:balances"
    assert cert.witness[0].action == "fund"
    assert certify_path(target, cert.witness,
                        invariant_id=cert.invariant_id).proven


def test_the_diagnosis_does_not_call_a_flipper_refused_when_a_set_opens_it():
    target = _target()
    plan = plan_to_violation(target, goals=("payout",), max_depth=4,
                             attempts_cap=5_000)
    diagnostic = plan.diagnostics[0]
    assert diagnostic["flippers"] == ["fund"]
    assert diagnostic["flippers_refuse"] == []


def _pipeline(name: str):
    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    return run_source_pipeline(PipelineConfig(
        source_path=str(HERE / f"{name}.sol"), contract_name=name,
        max_depth=4, write_finding=False))


def test_the_pipeline_alphabet_opens_a_gate_that_is_a_relation_among_inputs():
    result = _pipeline("InputGate")
    assert result.status == "REPRODUCED"
    steps = (result.certificate or {}).get("minimal_sequence") or []
    assert any(step["action"].endswith("fund") for step in steps), steps
    assert any(step["params"].get("__deploy__deadline") == 31536001
               and step["params"].get("__block_timestamp__") == 1
               and step["params"].get("__value__") for step in steps), steps

    guarded = _pipeline("InputGateGuarded")
    assert guarded.status != "REPRODUCED"
