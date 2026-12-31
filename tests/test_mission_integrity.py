"""Acceptance tests for the Mission Integrity Controller (Phase 2 + Phase 10 A/B/C/K).

Each test maps to a required Phase 10 scenario:

* A -- mission persistence across a restart, recovering the verified checkpoint;
* B -- a dependency failure is a supporting operation and the mission resumes;
* C -- an unrelated maintenance/research action cannot displace the assignment;
* K -- completion is refused while an acceptance criterion is unmet.
"""

from __future__ import annotations

import json

import pytest

from blackheart.mission_integrity import (
    ACTIVE,
    BLOCKED,
    CIRCULAR,
    COMPLETED,
    MET,
    PENDING,
    REPEATED,
    RESEARCH,
    STALLED,
    MAINTENANCE,
    MissionController,
    MissionGuardError,
    MissionIncompleteError,
    MissionIntegrityError,
)


def _mission(tmp_path, **overrides):
    kwargs = dict(
        objective="Audit the Acme Vault contract for a withdraw accounting bug",
        target="Acme/Vault",
        scope=["Acme/Vault", "0x00000000000000000000000000000000000000aa"],
        criteria=["c1:ingest the repository", "c2:model withdraw", "c3:reproduce the bug"],
    )
    kwargs.update(overrides)
    return MissionController.start(tmp_path / "mission.json", **kwargs)


# --------------------------------------------------------------------------- #
# A -- persistence and checkpoint recovery
# --------------------------------------------------------------------------- #
def test_mission_persists_across_restart(tmp_path):
    ctl = _mission(tmp_path)
    ctl.complete("c1", evidence="evidence/ingest.json")
    ctl.checkpoint("after-ingest")
    ctl.complete("c2", evidence="evidence/model.json")  # after the checkpoint

    # A process restart: a brand-new controller read from disk.
    reloaded = MissionController.load(tmp_path / "mission.json")
    assert reloaded.record.objective.startswith("Audit the Acme Vault")
    assert reloaded.record.target == "Acme/Vault"
    assert [c.status for c in reloaded.record.criteria] == [MET, MET, PENDING]

    # Recovery returns to the last *verified* checkpoint, not the last attempt.
    reloaded.recover()
    assert [c.status for c in reloaded.record.criteria] == [MET, PENDING, PENDING]
    assert reloaded.record.phase == "discovery"


def test_recover_without_checkpoint_is_refused(tmp_path):
    ctl = _mission(tmp_path)
    with pytest.raises(MissionIntegrityError):
        ctl.recover()


def test_hand_edited_record_is_rejected(tmp_path):
    _mission(tmp_path)
    path = tmp_path / "mission.json"
    data = json.loads(path.read_text())
    data["objective"] = "a different objective slipped in"
    path.write_text(json.dumps(data))
    with pytest.raises(MissionIntegrityError):
        MissionController.load(path)


# --------------------------------------------------------------------------- #
# B -- dependency failure is a supporting operation; the mission resumes
# --------------------------------------------------------------------------- #
def test_dependency_failure_is_supporting_and_mission_resumes(tmp_path):
    ctl = _mission(tmp_path)
    ctl.set_phase("modeling")

    with pytest.raises(RuntimeError):
        with ctl.maintenance("install solc", reason="the model needs solc",
                             scope=["toolchain"], return_to="modeling"):
            raise RuntimeError("install failed: network unavailable")

    assert ctl.record.status == ACTIVE
    assert ctl.record.phase == "modeling"  # control returned to the interrupted phase
    maintenance = [e for e in ctl.record.history if e["kind"] == MAINTENANCE]
    assert [e["result"] for e in maintenance] == ["started", "returned"]
    assert ctl.completion()["status"] == "INCOMPLETE"  # a failed install is not completion


# --------------------------------------------------------------------------- #
# C -- maintenance and research cannot displace the assignment
# --------------------------------------------------------------------------- #
def test_unrelated_research_is_rejected(tmp_path):
    ctl = _mission(tmp_path)
    decision = ctl.guard("refactor the unrelated logging subsystem", kind=RESEARCH)
    assert not decision.allowed
    assert "unrelated" in decision.reason


def test_related_research_is_allowed(tmp_path):
    ctl = _mission(tmp_path)
    assert ctl.guard("model the Vault withdraw path", kind=RESEARCH).allowed
    assert ctl.guard("reproduce the bug with a local fork", kind=RESEARCH).allowed


def test_maintenance_needs_a_reason_and_a_return_path(tmp_path):
    ctl = _mission(tmp_path)
    assert not ctl.guard("install x", kind=MAINTENANCE, reason="", return_to="modeling").allowed
    assert not ctl.guard("install x", kind=MAINTENANCE, reason="needed", return_to="").allowed
    assert ctl.guard("install x", kind=MAINTENANCE, reason="needed", return_to="modeling").allowed


def test_recursive_maintenance_is_refused(tmp_path):
    ctl = _mission(tmp_path)
    with ctl.maintenance("install solc", reason="needed", return_to="modeling"):
        decision = ctl.guard("install foundry", kind=MAINTENANCE, reason="needed",
                             return_to="modeling")
        assert not decision.allowed
        assert "recursive" in decision.reason


def test_maintenance_that_is_refused_does_not_run(tmp_path):
    ctl = _mission(tmp_path)
    with pytest.raises(MissionGuardError):
        with ctl.maintenance("install x", reason="", return_to="modeling"):
            pytest.fail("the body must not run when the guard refuses")


# --------------------------------------------------------------------------- #
# K -- completion is refused while a criterion is unmet
# --------------------------------------------------------------------------- #
def test_cannot_finish_with_unmet_criteria(tmp_path):
    ctl = _mission(tmp_path)
    ctl.complete("c1", evidence="evidence/ingest.json")
    with pytest.raises(MissionIncompleteError):
        ctl.finish()
    assert ctl.record.status == ACTIVE
    assert ctl.completion() == {"status": "INCOMPLETE", "met": ["c1"], "unmet": ["c2", "c3"]}


def test_finish_when_every_criterion_is_met(tmp_path):
    ctl = _mission(tmp_path)
    ctl.complete("c1", evidence="evidence/ingest.json")
    ctl.complete("c2", evidence="evidence/model.json")
    ctl.complete("c3", evidence="evidence/repro.txt")
    report = ctl.finish()
    assert report["status"] == "COMPLETE"
    assert ctl.record.status == COMPLETED


def test_completion_requires_evidence(tmp_path):
    ctl = _mission(tmp_path)
    with pytest.raises(ValueError):
        ctl.complete("c1")  # an empty response or a timeout is never completion
    assert ctl.record.criteria[0].status == PENDING


def test_a_failed_criterion_blocks_completion(tmp_path):
    ctl = _mission(tmp_path)
    ctl.complete("c1", evidence="e1")
    ctl.fail("c2", "the model could not be built")
    with pytest.raises(MissionIncompleteError):
        ctl.finish()


# --------------------------------------------------------------------------- #
# Stall detection
# --------------------------------------------------------------------------- #
def test_stall_detects_repeated_actions(tmp_path):
    ctl = _mission(tmp_path)
    for _ in range(3):
        ctl.log(RESEARCH, "scan the same file")
    assert ctl.stall()["status"] == REPEATED


def test_stall_detects_circular_work(tmp_path):
    ctl = _mission(tmp_path)
    for action in ("open A", "open B", "open A", "open B"):
        ctl.log(RESEARCH, action)
    assert ctl.stall()["status"] == CIRCULAR


def test_stall_detects_no_progress(tmp_path):
    ctl = _mission(tmp_path)
    for index in range(8):
        ctl.log(RESEARCH, f"distinct action {index}")
    assert ctl.stall()["status"] == STALLED


# --------------------------------------------------------------------------- #
# Immutability of the assignment
# --------------------------------------------------------------------------- #
def test_amend_requires_an_explicit_user_change(tmp_path):
    ctl = _mission(tmp_path)
    with pytest.raises(MissionIntegrityError):
        ctl.amend("objective", "something else")
    ctl.amend("objective", "Audit the Acme Vault contract, revised scope", by_user=True)
    assert ctl.record.objective == "Audit the Acme Vault contract, revised scope"


def test_a_cancelled_mission_runs_nothing(tmp_path):
    ctl = _mission(tmp_path)
    ctl.cancel()
    assert not ctl.guard("model the Vault withdraw path", kind=RESEARCH).allowed


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def test_cli_start_status_and_refused_finish(tmp_path, capsys):
    from blackheart.mission_integrity import main

    path = tmp_path / "m.json"
    assert main(["start", "--path", str(path), "--objective", "Audit Vault",
                 "--criterion", "c1:ingest"]) == 0
    assert main(["status", "--path", str(path)]) == 0
    assert main(["finish", "--path", str(path)]) == 2  # refused, criterion unmet
    assert main(["complete", "--path", str(path), "--criterion", "c1",
                 "--evidence", "e1"]) == 0
    assert main(["finish", "--path", str(path)]) == 0


# --------------------------------------------------------------------------- #
# Phase 9 integration: self-improvement and the loop policy consult the mission
# --------------------------------------------------------------------------- #
def test_selfimprove_refuses_when_the_mission_is_not_active(tmp_path):
    from blackheart import selfimprove

    ctl = MissionController.start(tmp_path / "m.json", objective="Audit Vault",
                                  criteria=["c1:ingest"])
    ctl.cancel()
    with pytest.raises(MissionGuardError):
        selfimprove.apply(tmp_path / "src", root=tmp_path / "root",
                          authorized_by="operator", mission=ctl)


def test_loop_policy_consults_the_mission_guard(tmp_path):
    from blackheart.loop.policy import decide
    from blackheart.loop.tools import Access, Effect, ToolSpec

    ctl = _mission(tmp_path)
    spec = ToolSpec(name="hunt", group="research", access=Access.TARGET, effect=Effect.READ)
    unrelated = decide(spec, {"scope": "unrelated.example.com"}, mission=ctl)
    assert not unrelated.allowed
    assert "mission guard" in unrelated.reason
    related = decide(spec, {"scope": "Acme/Vault"}, mission=ctl)
    assert "mission guard" not in related.reason


# --------------------------------------------------------------------------- #
# The mission in force: the guard is discovered, not passed
#
# A guard a caller has to pass is advisory -- every path that does not pass it is
# unguarded. `start` registers the record, `find_active_mission` resolves it, and
# the loop and self-improvement ask when they were handed no controller.
# --------------------------------------------------------------------------- #
def _isolated_mission_home(tmp_path, monkeypatch):
    """A mission home of its own, with no cwd record to be found by accident."""
    from blackheart.mission_integrity import MISSION_ENV, MISSION_HOME_ENV

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(MISSION_HOME_ENV, str(tmp_path / "home"))
    monkeypatch.delenv(MISSION_ENV, raising=False)
    return tmp_path / "home"


def test_start_registers_the_mission_in_force(tmp_path, monkeypatch):
    from blackheart.mission_integrity import find_active_mission

    _isolated_mission_home(tmp_path, monkeypatch)
    ctl = _mission(tmp_path)

    found = find_active_mission()
    assert found is not None
    assert found.record.mission_id == ctl.record.mission_id
    assert found.record.objective == ctl.record.objective
    assert ctl.summary()["in_force"] is True


def test_a_completed_or_cancelled_mission_is_no_longer_in_force(tmp_path, monkeypatch):
    from blackheart.mission_integrity import find_active_mission

    _isolated_mission_home(tmp_path, monkeypatch)
    ctl = MissionController.start(tmp_path / "m.json", objective="Audit Vault",
                                  criteria=["c1:ingest"])
    ctl.complete("c1", evidence="evidence/ingest.json")
    ctl.finish()
    assert find_active_mission() is None

    other = MissionController.start(tmp_path / "m2.json", objective="Audit Vault",
                                    criteria=["c1:ingest"])
    assert find_active_mission() is not None
    other.cancel()
    assert find_active_mission() is None


def test_the_env_var_names_the_mission_and_off_disables_discovery(tmp_path, monkeypatch):
    from blackheart.mission_integrity import MISSION_ENV, find_active_mission

    _isolated_mission_home(tmp_path, monkeypatch)
    ctl = MissionController.start(tmp_path / "m.json", objective="Audit Vault",
                                  criteria=["c1:ingest"])
    monkeypatch.setenv(MISSION_ENV, "off")
    assert find_active_mission() is None
    monkeypatch.setenv(MISSION_ENV, str(ctl.path))
    assert find_active_mission().record.mission_id == ctl.record.mission_id


def test_a_registered_record_that_is_missing_is_reported_not_read_as_no_mission(
        tmp_path, monkeypatch):
    """A broken registration must not answer `None`: that would drop the guard."""
    from blackheart.mission_integrity import find_active_mission, register_active

    _isolated_mission_home(tmp_path, monkeypatch)
    register_active(tmp_path / "gone.json")
    with pytest.raises(MissionIntegrityError) as excinfo:
        find_active_mission()
    assert "missing" in str(excinfo.value)


def test_a_hand_edited_record_is_refused_by_discovery(tmp_path, monkeypatch):
    from blackheart.mission_integrity import MISSION_ENV, find_active_mission

    _isolated_mission_home(tmp_path, monkeypatch)
    ctl = MissionController.start(tmp_path / "m.json", objective="Audit Vault",
                                  criteria=["c1:ingest"])
    data = json.loads(ctl.path.read_text())
    data["objective"] = "a different objective slipped in"
    ctl.path.write_text(json.dumps(data))
    monkeypatch.setenv(MISSION_ENV, str(ctl.path))
    with pytest.raises(MissionIntegrityError):
        find_active_mission()


def test_the_loop_guards_an_external_action_with_no_mission_argument(tmp_path, monkeypatch):
    """The same call is refused by the mission, not by a missing authorization."""
    from blackheart.loop.policy import decide
    from blackheart.loop.tools import Access, Effect, ToolSpec
    from blackheart.mission_integrity import MISSION_ENV

    _isolated_mission_home(tmp_path, monkeypatch)
    MissionController.start(tmp_path / "m.json",
                            objective="Audit the Acme Vault withdraw accounting",
                            target="Acme/Vault", criteria=["c1:ingest"])
    spec = ToolSpec(name="hunt", group="research", access=Access.TARGET, effect=Effect.READ)

    guarded = decide(spec, {}, scope="unrelated.example.com")
    assert not guarded.allowed
    assert "mission guard" in guarded.reason

    monkeypatch.setenv(MISSION_ENV, "off")
    unguarded = decide(spec, {}, scope="unrelated.example.com")
    assert "mission guard" not in unguarded.reason
    assert "no authorization record" in unguarded.reason


def test_a_local_action_is_never_gated_by_the_mission(tmp_path, monkeypatch):
    from blackheart.loop.policy import decide
    from blackheart.loop.tools import Access, Effect, ToolSpec

    _isolated_mission_home(tmp_path, monkeypatch)
    MissionController.start(tmp_path / "m.json", objective="Audit Vault",
                            criteria=["c1:ingest"])
    spec = ToolSpec(name="version", group="product", access=Access.LOCAL, effect=Effect.READ)
    assert decide(spec, {}).allowed


def test_an_unreadable_mission_refuses_an_external_action(tmp_path, monkeypatch):
    """Fail closed: a broken record is not permission to act."""
    from blackheart.loop.policy import decide
    from blackheart.loop.tools import Access, Effect, ToolSpec
    from blackheart.mission_integrity import register_active

    _isolated_mission_home(tmp_path, monkeypatch)
    register_active(tmp_path / "gone.json")
    spec = ToolSpec(name="hunt", group="research", access=Access.TARGET, effect=Effect.READ)
    decision = decide(spec, {"scope": "unrelated.example.com"})
    assert not decision.allowed
    assert "unreadable" in decision.reason


def test_selfimprove_discovers_the_mission_in_force(tmp_path, monkeypatch):
    from blackheart import selfimprove

    _isolated_mission_home(tmp_path, monkeypatch)
    ctl = MissionController.start(tmp_path / "m.json", objective="Audit Vault",
                                  criteria=["c1:ingest"])
    ctl.pause()
    with pytest.raises(MissionGuardError):
        selfimprove.apply(tmp_path / "src", root=tmp_path / "root",
                          authorized_by="operator")


# --------------------------------------------------------------------------- #
# Every guard decision is recorded
# --------------------------------------------------------------------------- #
def test_every_guard_decision_is_recorded(tmp_path):
    ctl = _mission(tmp_path)
    refused = ctl.guard("rename the company", kind=RESEARCH)
    allowed = ctl.guard("model the Vault withdraw path", kind=RESEARCH)
    assert refused.recorded and allowed.recorded
    entries = [e for e in ctl.record.history if e["kind"] == "guard"]
    assert [e["allowed"] for e in entries] == [False, True]
    assert entries[0]["reason"] == refused.reason
    # The record on disk carries the decision too, not only the in-memory object.
    reloaded = MissionController.load(ctl.path)
    assert [e["allowed"] for e in reloaded.record.history if e["kind"] == "guard"] == [False, True]


def test_repeated_refusals_are_not_read_as_repeated_work(tmp_path):
    ctl = _mission(tmp_path)
    for _ in range(3):
        assert not ctl.guard("rename the company", kind=RESEARCH).allowed
    assert ctl.stall()["status"] != REPEATED


# --------------------------------------------------------------------------- #
# CLI: which mission is in force
# --------------------------------------------------------------------------- #
def test_cli_reports_the_mission_in_force(tmp_path, monkeypatch, capsys):
    from blackheart.mission_integrity import MISSION_ENV, main

    _isolated_mission_home(tmp_path, monkeypatch)
    assert main(["active"]) == 2  # nothing registered
    ctl = MissionController.start(tmp_path / "m.json", objective="Audit Vault",
                                  criteria=["c1:ingest"])
    assert main(["active"]) == 0
    assert ctl.record.mission_id in capsys.readouterr().out
    monkeypatch.setenv(MISSION_ENV, "off")
    assert main(["active"]) == 2


def test_cli_clears_the_registration(tmp_path, monkeypatch):
    from blackheart.mission_integrity import find_active_mission, main

    _isolated_mission_home(tmp_path, monkeypatch)
    MissionController.start(tmp_path / "m.json", objective="Audit Vault",
                            criteria=["c1:ingest"])
    assert main(["active", "--clear"]) == 0
    assert find_active_mission() is None


def test_cli_commands_default_to_the_mission_in_force(tmp_path, monkeypatch, capsys):
    """The operator should not have to re-type --path at every step."""
    from blackheart.mission_integrity import main

    _isolated_mission_home(tmp_path, monkeypatch)
    MissionController.start(tmp_path / "m.json", objective="Audit the Acme Vault withdraw",
                            criteria=["c1:ingest"])
    assert main(["status"]) == 0
    assert "Acme Vault" in capsys.readouterr().out
    assert main(["guard", "--action", "rename the company website"]) == 2
    assert main(["complete", "--criterion", "c1", "--evidence", "e1"]) == 0
    assert main(["finish"]) == 0
    assert main(["status"]) == 2  # the completed mission is no longer in force


def test_the_selfimprove_cli_reports_a_mission_refusal_without_a_traceback(
        tmp_path, monkeypatch, capsys):
    """Discovery is on, so provisioning can be refused: that must read as a refusal."""
    from blackheart.cli import main

    _isolated_mission_home(tmp_path, monkeypatch)
    ctl = MissionController.start(tmp_path / "m.json", objective="Audit Vault",
                                  criteria=["c1:ingest"])
    ctl.pause()
    code = main(["selfimprove", str(tmp_path / "src"), "--apply",
                 "--authorized-by", "operator", "--root", str(tmp_path / "root")])
    assert code == 2
    assert "refused by the mission in force" in capsys.readouterr().err


def test_a_home_that_cannot_be_written_leaves_the_guard_off_and_says_so(tmp_path, monkeypatch):
    """The record is the assignment; the registration is how the guard finds it."""
    from blackheart.mission_integrity import MISSION_HOME_ENV, find_active_mission

    monkeypatch.chdir(tmp_path)
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory")
    monkeypatch.setenv(MISSION_HOME_ENV, str(blocker / "home"))
    monkeypatch.delenv("BLACKHEART_MISSION", raising=False)

    ctl = MissionController.start(tmp_path / "m.json", objective="Audit Vault",
                                  criteria=["c1:ingest"])
    assert ctl.summary()["in_force"] is False
    assert any("register failed" in e["action"] for e in ctl.record.history)
    assert find_active_mission() is None
