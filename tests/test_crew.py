"""The mission crew: one supervisor, many bounded units.

These are the acceptance bars for the composition layer: the DAG is
deterministic, independent units really run at the same time, the verifier is a
separate unit from the producer, a unit cannot widen scope, the budget is
enforced, and a source tree is taken from intake to a reproduced witness.
"""

from __future__ import annotations

import json
import threading

import pytest

from blackheart.chainedlog import ChainedLog
from blackheart.crew import (
    CrewConfig,
    CrewError,
    UnitOutcome,
    UnitRole,
    plan_mission,
    run_crew,
)
from blackheart.crew import supervisor


VULNERABLE = """
contract Vault {
    address public owner;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }

    function setOwner(address newOwner) external { owner = newOwner; }

    function drain() external {
        require(msg.sender == owner);
        totalSupply = 0;
    }
}
"""


# --------------------------------------------------------------------------- #
# Planning
# --------------------------------------------------------------------------- #

def test_a_registry_plan_is_a_deterministic_dag_with_one_search_per_strategy():
    config = CrewConfig(target="permit-replay",
                        strategies=("exhaustive", "corpus", "random"))
    plan = plan_mission(config)
    assert plan.kind == "registry"
    names = [unit.name for unit in plan.units]
    assert names == ["recon", "search:exhaustive", "search:corpus",
                     "search:random", "challenge", "verify", "report"]
    assert plan.unit("recon").depends_on == ()
    for strategy in ("exhaustive", "corpus", "random"):
        assert plan.unit(f"search:{strategy}").depends_on == ("recon",)
    # The challenge attacks every producer, and the verifier only runs after it.
    assert plan.unit("challenge").role == UnitRole.CHALLENGE
    assert plan.unit("challenge").challenged == (
        "search:exhaustive", "search:corpus", "search:random")
    assert plan.unit("verify").depends_on == (
        "search:exhaustive", "search:corpus", "search:random", "challenge")
    assert plan.unit("report").depends_on == ("verify",)
    assert plan.to_dict() == plan_mission(config).to_dict()


def test_a_source_plan_runs_intake_and_scan_in_parallel():
    config = CrewConfig(source="/tmp/does-not-need-to-exist")
    plan = plan_mission(config)
    assert plan.kind == "source"
    names = [unit.name for unit in plan.units]
    assert names == ["intake", "scan", "model", "search", "challenge", "verify",
                     "report"]
    assert plan.unit("intake").depends_on == ()
    assert plan.unit("scan").depends_on == ()
    assert plan.unit("model").depends_on == ("intake",)
    assert plan.unit("search").depends_on == ("model",)
    assert plan.unit("challenge").challenged == ("search",)
    assert plan.unit("verify").depends_on == ("search", "challenge")


def test_an_unknown_strategy_is_refused_before_anything_runs():
    with pytest.raises(CrewError):
        plan_mission(CrewConfig(target="permit-replay", strategies=("nope",)))


def test_exactly_one_of_target_or_source_is_required():
    with pytest.raises(ValueError):
        CrewConfig()
    with pytest.raises(ValueError):
        CrewConfig(target="permit-replay", source="/tmp")
    with pytest.raises(ValueError):
        CrewConfig(source="/tmp", control="safe")


# --------------------------------------------------------------------------- #
# Concurrency
# --------------------------------------------------------------------------- #

def test_independent_search_units_really_run_at_the_same_time(monkeypatch):
    # A fake unit isolates the supervisor's scheduling from engine runtime: the
    # barrier can only be crossed if both search units are in flight at once.
    barrier = threading.Barrier(2, timeout=10)
    started: list[str] = []

    def fake(spec, ctx):
        started.append(spec.name)
        if spec.role == UnitRole.SEARCH:
            barrier.wait()
        return UnitOutcome(unit=spec.name, role=spec.role.value,
                           engine=spec.engine, summary="fake",
                           detail={"certified": 0})

    monkeypatch.setattr(supervisor, "run_unit", fake)
    result = run_crew(CrewConfig(target="permit-replay",
                                 strategies=("exhaustive", "random"),
                                 workers=2))
    assert "search:exhaustive" in started and "search:random" in started
    assert result.verdict == "NO_FINDINGS"


# --------------------------------------------------------------------------- #
# The verifier is a separate unit and the verdict is honest
# --------------------------------------------------------------------------- #

def test_a_separate_verifier_reproduces_and_is_never_called_verified():
    result = run_crew(CrewConfig(target="permit-replay",
                                 strategies=("exhaustive",), depth=5))
    assert result.verdict == "REPRODUCED"
    assert result.verifier_results
    for finding in result.verifier_results:
        assert finding["producer"] == "search:exhaustive"
        assert finding["disposition"] == "REPRODUCED"
        assert finding["independence"] == "SAME_ENGINE"
        assert finding["reachable_by_attacker"] is True
    report = next(o for o in result.outcomes if o.unit == "report")
    assert report.detail["verified"] == 0
    assert any("not independently verified" in note for note in result.notes)


def test_an_out_of_scope_asset_is_rejected_by_the_verifier():
    result = run_crew(CrewConfig(target="permit-replay",
                                 strategies=("exhaustive",), depth=5,
                                 in_scope=False))
    assert result.verifier_results
    assert all(f["disposition"] == "REJECTED" for f in result.verifier_results)
    assert result.verdict == "UNVERIFIED"


# --------------------------------------------------------------------------- #
# Budget and audit
# --------------------------------------------------------------------------- #

def test_the_budget_stops_new_units_and_the_run_is_incomplete():
    result = run_crew(CrewConfig(target="permit-replay",
                                 strategies=("exhaustive", "random"),
                                 budget_turns=1))
    assert result.verdict == "INCOMPLETE"
    skipped = [o.unit for o in result.outcomes if o.status == "SKIPPED"]
    assert "search:exhaustive" in skipped and "verify" in skipped
    assert any("budget" in o.summary for o in result.outcomes
               if o.status == "SKIPPED")


def test_every_unit_outcome_is_written_to_a_hash_chained_log(tmp_path):
    audit = tmp_path / "crew-audit.jsonl"
    result = run_crew(CrewConfig(target="permit-replay",
                                 strategies=("exhaustive",), depth=5,
                                 audit_path=str(audit)))
    log = ChainedLog(audit)
    events = log.events()
    assert len(events) == len(result.outcomes)
    assert log.corruption_report()["ok"] is True
    assert {e["id"] for e in events} == {o.unit for o in result.outcomes}


# --------------------------------------------------------------------------- #
# A source tree, end to end
# --------------------------------------------------------------------------- #

def test_a_source_tree_goes_from_intake_to_a_reproduced_witness(tmp_path):
    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    result = run_crew(CrewConfig(source=str(tmp_path), depth=3, workers=2))
    assert [o.unit for o in result.outcomes] == [
        "intake", "scan", "model", "search", "challenge", "verify", "report"]
    assert all(o.status == "RAN" for o in result.outcomes)
    assert result.verdict == "REPRODUCED"
    invariants = {f["invariant_id"] for f in result.verifier_results}
    assert "authorization:owner" in invariants
    assert all(f["reachable_by_attacker"] for f in result.verifier_results)
    json.dumps(result.to_dict())
