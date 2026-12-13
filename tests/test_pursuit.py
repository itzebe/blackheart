"""The pursuit: never stop at "hard", never claim "clean", and stay fast.

The acceptance bar for "it should never conclude a target is a hard target":

* a target with a real bug is reproduced (and reported as a certified lead, not a
  finding, until scope and an independent reproduction exist);
* a target with no witness inside the bound is ``INCOMPLETE`` with a residual and
  ranked next actions -- never ``CLEAN``, ``SAFE`` or ``HARD_TARGET``;
* the negative statuses are refused at the one enforcement point, so a caller
  cannot introduce one;
* the loop is bounded and fast: a fixture run finishes well inside its budget.
"""

from __future__ import annotations

import pytest

from blackheart.pursuit import (
    BLOCKED,
    CERTIFIED_LEAD,
    FORBIDDEN,
    INCOMPLETE,
    MODEL_GAP,
    NO_WITNESS,
    REPRODUCED,
    PursuitContractError,
    PursuitResult,
    assert_no_negative,
    pursue,
    residual_for,
)

FIXTURE = "harnesses/struct-queue/src"


# --------------------------------------------------------------------------- #
# the contract: no terminal negative, ever
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("status", FORBIDDEN)
def test_every_forbidden_status_is_refused(status):
    with pytest.raises(PursuitContractError):
        assert_no_negative(status)


def test_an_unknown_status_is_refused_too():
    with pytest.raises(PursuitContractError):
        assert_no_negative("PROBABLY_FINE")


def test_a_result_cannot_be_built_with_a_negative_status():
    with pytest.raises(PursuitContractError):
        PursuitResult(status="CLEAN")


def test_the_only_statuses_are_proofs_and_gaps():
    from blackheart.pursuit import STATUSES

    assert set(STATUSES) == {REPRODUCED, CERTIFIED_LEAD, INCOMPLETE, BLOCKED}


# --------------------------------------------------------------------------- #
# a real bug is reproduced
# --------------------------------------------------------------------------- #

def test_a_vulnerable_target_is_reproduced_and_never_called_a_finding():
    result = pursue(FIXTURE, contract="VulnerableQueue", rounds=1, depth=2,
                    budget_seconds=120)
    assert result.status in (REPRODUCED, CERTIFIED_LEAD)
    assert result.rounds and result.rounds[0].status == "REPRODUCED"
    # A model-level reproduction is a lead, not a confirmed finding.
    assert result.finding_status != "CONFIRMED" or result.status == REPRODUCED
    assert result.residual is None


def test_the_pursuit_is_fast_on_a_small_target():
    result = pursue(FIXTURE, contract="VulnerableQueue", rounds=1, depth=2,
                    budget_seconds=60)
    assert result.seconds < 30


# --------------------------------------------------------------------------- #
# no witness is a gap with next actions, not a verdict
# --------------------------------------------------------------------------- #

def test_a_guarded_twin_is_incomplete_with_named_next_actions():
    result = pursue(FIXTURE, contract="SafeQueue", rounds=2, depth=2,
                    budget_seconds=120)
    assert result.status == INCOMPLETE
    assert result.residual is not None
    assert result.residual.kind in (MODEL_GAP, NO_WITNESS)
    assert result.next_actions
    # The first action is the cheap one: widen the bound.
    assert result.next_actions[0].rank == 1
    assert "bound" in result.next_actions[0].action
    # Every action says why, so an operator knows what it buys.
    assert all(action.why for action in result.next_actions)


def test_the_line_never_reads_as_a_conclusion_about_safety():
    result = pursue(FIXTURE, contract="SafeQueue", rounds=1, depth=2,
                    budget_seconds=60)
    line = result.line().lower()
    assert "incomplete" in line
    for word in ("clean", "safe", "invulnerable", "unexploitable", "hard target"):
        assert word not in line


def test_a_missing_budget_is_reported_as_a_budget_round():
    result = pursue(FIXTURE, contract="SafeQueue", rounds=3, depth=2,
                    budget_seconds=0.5)
    assert result.status == INCOMPLETE
    assert any(round_.status == "BUDGET" for round_ in result.rounds) or \
        "budget" in " ".join(result.notes).lower()


# --------------------------------------------------------------------------- #
# the residual reader is shared with the other engines
# --------------------------------------------------------------------------- #

def test_a_model_gap_names_the_items_outside_the_model():
    residual = residual_for({"model_coverage": {"items": [
        {"file": "A.sol", "line": 12, "what": "assembly", "status": "UNMODELLED"}]}})
    assert residual.kind == MODEL_GAP
    assert "A.sol:12" in residual.next_actions[0].why
    assert any("protocol" in a.action for a in residual.next_actions)


def test_an_untested_belief_is_its_own_residual():
    residual = residual_for({"belief": {"ledger": "UNTESTED",
                                        "claims": [{"verdict": "UNTESTABLE"}]}})
    assert any("untested claims" in a.action for a in residual.next_actions)


def test_a_hunt_that_stops_carries_the_same_residual():
    from blackheart.hunt import HuntConfig, hunt
    from blackheart.invariants.reference_targets import SafeVault
    from blackheart.toolchain.enforce import self_test_authority

    with self_test_authority("test"):
        result = hunt(SafeVault(), HuntConfig(), compatibility=None)
    payload = result.to_dict()
    assert payload["residual"], "a stopped hunt must say what it could not see"
    assert payload["residual"]["next_actions"]


def test_a_derived_model_that_cannot_be_built_is_blocked_not_clean(tmp_path):
    (tmp_path / "notes.txt").write_text("nothing executable here", encoding="utf-8")
    result = pursue(str(tmp_path), rounds=1, depth=2, budget_seconds=30)
    assert result.status == BLOCKED
    assert result.residual is not None
    assert result.next_actions


def test_a_raising_round_is_recorded_and_escalated_not_fatal(monkeypatch):
    """A crash inside one round is not a verdict about the target."""
    import blackheart.pursuit as pursuit
    from blackheart.pipeline import PipelineConfig

    calls = {"n": 0}
    real = pursuit.pursue

    class Boom(RuntimeError):
        pass

    import blackheart.pipeline as pipeline_module

    def exploding_run(config: PipelineConfig):
        calls["n"] += 1
        raise Boom("engine blew up")

    monkeypatch.setattr(pipeline_module, "run_source_pipeline", exploding_run)
    result = real(FIXTURE, contract="VulnerableQueue", rounds=2, depth=2,
                  budget_seconds=60)
    assert calls["n"] == 2, "every round must be attempted"
    assert result.status == BLOCKED
    assert "Boom" in result.residual.detail
    assert result.next_actions
    assert all(round_.status == "ERROR" for round_ in result.rounds)
