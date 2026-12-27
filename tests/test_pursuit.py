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


def test_scope_is_passed_to_the_pipeline_only_when_the_operator_declares_it(monkeypatch):
    """A pursuit can reach CONFIRMED only through a declared scope, never by default."""
    import blackheart.pipeline as pipeline_module
    from blackheart.pipeline import PipelineResult

    seen: list = []

    def recording_run(config):
        seen.append(config)
        return PipelineResult(address="", chain_id=0, status="INCOMPLETE",
                              target="VulnerableQueue")

    monkeypatch.setattr(pipeline_module, "run_source_pipeline", recording_run)
    from blackheart.pursuit import pursue

    pursue(FIXTURE, contract="VulnerableQueue", rounds=1, depth=2, budget_seconds=30)
    pursue(FIXTURE, contract="VulnerableQueue", rounds=1, depth=2, budget_seconds=30,
           in_scope=True, scope_reference="program:acme", authorized_by="alice")
    undeclared, declared = seen[0], seen[-1]
    assert undeclared.in_scope is None
    assert undeclared.authorization_gate_passed is None
    assert declared.in_scope is True
    assert declared.authorization_gate_passed is True
    assert declared.scope_reference == "program:acme"


def test_a_round_that_adds_nothing_jumps_instead_of_stepping(monkeypatch):
    """Geometric escalation: an unproductive round doubles the next bound."""
    import blackheart.pipeline as pipeline_module
    from blackheart.pipeline import PipelineResult

    depths: list[int] = []

    def flat_run(config):
        depths.append(config.max_depth)
        return PipelineResult(address="", chain_id=0, status="NO_VIOLATION",
                              target="VulnerableQueue",
                              model_coverage={"items": []})

    monkeypatch.setattr(pipeline_module, "run_source_pipeline", flat_run)
    from blackheart.pursuit import pursue

    result = pursue(FIXTURE, contract="VulnerableQueue", rounds=4, depth=2,
                    budget_seconds=60)
    assert depths[0] == 2
    assert max(depths) > 3, "a flat round must widen faster than +1"
    assert any("added no reachable state" in note for note in result.notes)


def test_the_residual_vocabulary_covers_every_status_and_never_reads_as_clean():
    """One reader for drive/hunt/pursuit; an unknown status is a gap."""
    from blackheart.pursuit import residual_for_status

    assert residual_for_status("INCOMPLETE").kind == "NO_WITNESS"
    assert residual_for_status("REPRODUCED").kind == "NO_DEPLOYMENT"
    assert residual_for_status("BLOCKED").kind == "MODEL_GAP"
    unknown = residual_for_status("SOMETHING_NEW")
    assert unknown.kind == "MODEL_GAP" and "unclassified" in unknown.detail
    for word in ("CLEAN", "SAFE", "HARD_TARGET", "NOT_VULNERABLE"):
        assert residual_for_status(word).kind == "MODEL_GAP"


def test_drive_reports_the_same_residual_as_every_other_layer(tmp_path):
    """A stopped drive is legible in the shared vocabulary."""
    from blackheart.drive import DriveResult

    result = DriveResult(path=str(FIXTURE), status="LEADS_ONLY")
    payload = result.residual
    assert payload["kind"] == "NO_WITNESS"
    assert "residual" in result.as_dict()


def test_a_payable_determination_is_the_only_none_residual():
    """NONE means nothing outstanding, and only the bounty gate may say it."""
    from blackheart.pursuit import residual_for_status

    assert residual_for_status("PAYABLE").kind == "NONE"
    assert residual_for_status("POTENTIALLY PAYABLE").kind == "NO_DEPLOYMENT"
    assert residual_for_status("NOT PAYABLE").kind == "ELIGIBILITY"
    assert residual_for_status("UNRESOLVED").kind == "EVIDENCE"
    # A search status can never produce it, whatever the wording.
    for word in ("FOUND", "VERIFIED", "CONFIRMED", "REPRODUCED", "LEADS_ONLY"):
        assert residual_for_status(word).kind != "NONE"


def test_driver_and_mission_carry_the_residual(tmp_path):
    """The one-command paths speak the same vocabulary as hunt and pursuit."""
    from blackheart.driver import DriverResult
    from blackheart.mission import PayableAssessment

    refused = DriverResult(source=str(FIXTURE), decision="REFUSED",
                           reason="out of scope")
    assert refused.residual["kind"] == "MODEL_GAP"
    assert "residual" in refused.to_dict()

    payable = PayableAssessment(determination="PAYABLE", disposition="A_SUBMISSION_READY")
    assert payable.residual["kind"] == "NONE"
    blocked = PayableAssessment(determination="UNRESOLVED", disposition="F_NOT_ASSESSED",
                               blockers=["no deployment"])
    assert blocked.residual["kind"] == "EVIDENCE"
    assert "residual" in blocked.to_dict()


JS_VULNERABLE = """
export class Token {
  constructor() { this.balances = {}; this.total = 0; }
  transfer(from, to, amount) { this.balances[to] += amount; }
}
"""

JS_GUARDED = """
export class Token {
  constructor() { this.balances = {}; this.total = 0; }
  transfer(from, to, amount) {
    if (this.balances[from] < amount) throw new Error("insufficient");
    this.balances[from] -= amount;
    this.balances[to] += amount;
  }
}
"""


def _tree(root, name: str, body: str):
    path = root / name
    path.mkdir(parents=True, exist_ok=True)
    (path / "token.js").write_text(body, encoding="utf-8")
    return str(path)


def test_the_pursuit_works_a_tree_without_a_solidity_surface(tmp_path):
    """A JS/TS target is worked by the derived model, not refused as 'no surface'."""
    from blackheart.pursuit import pursue

    source = _tree(tmp_path, "vuln", JS_VULNERABLE)
    control = _tree(tmp_path, "guard", JS_GUARDED)
    result = pursue(source, control_source=control, rounds=1, depth=2,
                    budget_seconds=60)
    assert result.status == "CERTIFIED_LEAD", result.notes
    assert result.rounds[0].status == "REPRODUCED"
    assert result.rounds[0].invariant  # the invariant that broke is named
    assert result.residual is None, "a lead carries no residual"


def test_a_control_that_breaks_the_same_invariant_is_not_a_lead(tmp_path):
    """A witness the control shares distinguishes nothing, so it is not a lead."""
    from blackheart.pursuit import pursue

    source = _tree(tmp_path, "vuln", JS_VULNERABLE)
    control = _tree(tmp_path, "twin", JS_VULNERABLE)
    result = pursue(source, control_source=control, rounds=1, depth=2,
                    budget_seconds=60)
    assert result.rounds[0].status == "CONTROL_ALSO_VULNERABLE"
    assert result.status != "CERTIFIED_LEAD"
    assert result.status != "REPRODUCED"


def test_a_tree_the_scanner_cannot_model_stays_blocked(tmp_path):
    """No model is BLOCKED, never a clean result."""
    from blackheart.pursuit import pursue

    source = tmp_path / "odd"
    source.mkdir()
    (source / "token.py").write_text(
        "class Token:\n"
        "    def __init__(self):\n"
        "        self.balances = {}\n"
        "    def transfer(self, a, b, amount):\n"
        "        self.balances[b] = self.balances.get(b, 0) + amount\n",
        encoding="utf-8")
    result = pursue(str(source), rounds=1, depth=2, budget_seconds=30)
    assert result.status == "BLOCKED"
    assert result.residual.kind == "NOT_DERIVABLE"
