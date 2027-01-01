"""The repository's declaration of where its work runs.

A chat started in this repository has the InstaBox credential injected; CI and a
plain checkout do not. ``.blackheart-cloud.json`` says ``require:
"when_credentialed"``, so the *same* declaration makes a chat run on the machine
and leaves CI credential-free and local. These tests pin every branch of that
rule, the machine default, and the refusal a heavy command gets when it is run
in the wrong place -- including that the refusal names the remedy.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from blackheart.cli import main
from blackheart.cloud import CREDENTIAL_ENV
from blackheart.cloud import policy as P

CRED = {CREDENTIAL_ENV: "ibk_test_key"}
NO_CRED = {CREDENTIAL_ENV: ""}


@pytest.fixture(autouse=True)
def _the_declaration_is_visible(monkeypatch):
    """These tests are about the declaration: the suite's off switch is cleared."""
    monkeypatch.delenv(P.ENV_POLICY, raising=False)


class _Barrier:
    """A stand-in for the pre-task barrier, which talks to the InstaBox API."""

    def __init__(self, identity=None, failure=None):
        self.identity = identity
        self.failure = failure
        self.calls: list = []

    def __call__(self, *, selector=None, task_id="", **_kwargs):
        self.calls.append((task_id, selector))
        if self.failure is not None:
            raise self.failure
        return self.identity


def _identity(name: str = "jonathan"):
    from blackheart.cloud.lifecycle import MachineIdentity

    return MachineIdentity(
        machine_id="m_test", name=name, state="running", host="ip-10-0-0-7",
        kernel="Linux 6.8.0-40-generic", checked_at="2026-12-31T23:00:00Z",
        via="start", started=True, duration_ms=22_600,
    )


@pytest.fixture
def machine_up(monkeypatch):
    """The barrier answers as a started machine, and the gate is watched."""
    import blackheart.cloud.lifecycle as lifecycle

    barrier = _Barrier(identity=_identity())
    monkeypatch.setattr(lifecycle, "ensure_execution_environment_ready", barrier)
    return barrier


def declare(directory: Path, payload, *, name: str = ".blackheart-cloud.json") -> Path:
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(payload if isinstance(payload, str) else json.dumps(payload))
    return path


# --------------------------------------------------------------------------- #
# The declaration
# --------------------------------------------------------------------------- #

def test_no_declaration_means_no_requirement(tmp_path):
    assert P.load_policy(tmp_path).declared is False
    assert P.cloud_required(CRED, start=tmp_path) is False
    assert P.cloud_machine_default({}, start=tmp_path) is None


def test_when_credentialed_follows_the_credential(tmp_path):
    declare(tmp_path, {"machine": "jonathan", "require": "when_credentialed"})
    assert P.cloud_required(CRED, start=tmp_path) is True
    assert P.cloud_required(NO_CRED, start=tmp_path) is False


def test_true_is_mandatory_even_without_a_credential(tmp_path):
    declare(tmp_path, {"require": True})
    assert P.cloud_required(NO_CRED, start=tmp_path) is True


def test_false_is_never_required(tmp_path):
    declare(tmp_path, {"require": False})
    assert P.cloud_required(CRED, start=tmp_path) is False


def test_the_default_when_the_file_only_names_a_machine_is_when_credentialed(tmp_path):
    declare(tmp_path, {"machine": "jonathan"})
    assert P.load_policy(tmp_path).require == "when_credentialed"
    assert P.cloud_required(CRED, start=tmp_path) is True


@pytest.mark.parametrize("value,expected", [("1", True), ("on", True), ("0", False), ("off", False)])
def test_the_environment_overrides_the_file_both_ways(tmp_path, value, expected):
    declare(tmp_path, {"require": not expected})
    env = dict(CRED, **{P.ENV_REQUIRE: value})
    assert P.cloud_required(env, start=tmp_path) is expected


def test_a_parent_declaration_applies_to_a_subdirectory(tmp_path):
    declare(tmp_path, {"machine": "jonathan", "require": "when_credentialed"})
    deep = tmp_path / "blackheart" / "cloud"
    deep.mkdir(parents=True)
    assert P.load_policy(deep).declared is True
    assert P.cloud_required(CRED, start=deep) is True


def test_the_dot_directory_spelling_is_read_too(tmp_path):
    declare(tmp_path, {"machine": "box"}, name=".blackheart/cloud.json")
    assert P.load_policy(tmp_path).machine == "box"


def test_a_broken_declaration_is_reported_and_stays_safe(tmp_path):
    declare(tmp_path, "{not json")
    policy = P.load_policy(tmp_path)
    assert "unreadable" in policy.error
    # The safe reading: a chat (credential present) still runs on the machine,
    # a credential-free CI is still allowed to run locally.
    assert P.cloud_required(CRED, start=tmp_path) is True
    assert P.cloud_required(NO_CRED, start=tmp_path) is False


def test_a_require_value_outside_the_vocabulary_is_reported(tmp_path):
    declare(tmp_path, {"require": "sometimes"})
    policy = P.load_policy(tmp_path)
    assert "require must be" in policy.error


def test_the_machine_default_is_the_declaration_unless_the_environment_names_one(tmp_path):
    declare(tmp_path, {"machine": "jonathan"})
    assert P.cloud_machine_default({}, start=tmp_path) == "jonathan"
    assert P.cloud_machine_default({P.ENV_MACHINE: "other"}, start=tmp_path) == "other"


# --------------------------------------------------------------------------- #
# The local-work refusal
# --------------------------------------------------------------------------- #

def test_a_heavy_command_is_refused_with_the_remedy(tmp_path):
    """The remedy is the spelling that actually runs on the machine.

    The machine runs the synced tree with its own ``python3`` and has no
    ``blackheart`` console script, so ``blackheart hunt …`` there exits ``127``
    (measured 2026-12-31); the message must name the form that works.
    """
    declare(tmp_path, {"machine": "jonathan", "require": "when_credentialed"})
    message = P.require_cloud_execution("pipeline", CRED, start=tmp_path)
    assert message is not None
    assert "blackheart cloud session -- python3 -m blackheart pipeline" in message
    assert "BLACKHEART_ALLOW_LOCAL=1" in message


def test_the_operator_word_allows_one_local_run(tmp_path):
    declare(tmp_path, {"require": True})
    env = dict(CRED, **{P.ENV_ALLOW_LOCAL: "1"})
    assert P.require_cloud_execution("pipeline", env, start=tmp_path) is None


def test_a_cloud_session_may_run_the_command(tmp_path):
    declare(tmp_path, {"require": True})
    env = dict(CRED, **{P.ENV_SESSION: "1"})
    assert P.require_cloud_execution("pipeline", env, start=tmp_path) is None


def test_without_a_credential_the_guard_is_inert(tmp_path):
    declare(tmp_path, {"require": "when_credentialed"})
    assert P.require_cloud_execution("pipeline", NO_CRED, start=tmp_path) is None


def test_the_heavy_command_list_names_the_work_not_the_inspection():
    assert "pipeline" in P.HEAVY_COMMANDS
    assert "mission" in P.HEAVY_COMMANDS
    # Inspection commands are what a machine checks itself with: never gated.
    for cheap in ("doctor", "coverage", "ground", "scan"):
        assert cheap not in P.HEAVY_COMMANDS


# --------------------------------------------------------------------------- #
# On the CLI
# --------------------------------------------------------------------------- #

def test_cli_policy_reports_the_declaration(tmp_path, monkeypatch, capsys):
    declare(tmp_path, {"machine": "jonathan", "require": "when_credentialed"})
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(CREDENTIAL_ENV, "ibk_test_key")
    assert main(["cloud", "policy"]) == 0
    out = capsys.readouterr().out
    assert "machine: jonathan" in out
    assert "machine required here: yes" in out


def test_cli_refuses_a_heavy_command_locally_and_names_the_session(
    tmp_path, monkeypatch, capsys, machine_up
):
    declare(tmp_path, {"machine": "jonathan", "require": "when_credentialed"})
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(CREDENTIAL_ENV, "ibk_test_key")
    monkeypatch.delenv(P.ENV_ALLOW_LOCAL, raising=False)
    monkeypatch.delenv(P.ENV_SESSION, raising=False)
    rc = main(["pipeline", "--source", str(tmp_path / "empty")])
    assert rc == 2
    err = capsys.readouterr().err
    assert "runs its work on the InstaBox machine" in err
    assert "cloud session" in err
    # The machine came up before the refusal, and never instead of it.
    assert machine_up.calls == [("prework-pipeline", "jonathan")]
    assert "machine jonathan is up and verified" in err


def test_cli_lets_the_command_through_when_the_operator_says_so(
    tmp_path, monkeypatch, capsys, machine_up
):
    declare(tmp_path, {"machine": "jonathan", "require": "when_credentialed"})
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(CREDENTIAL_ENV, "ibk_test_key")
    monkeypatch.setenv(P.ENV_ALLOW_LOCAL, "1")
    main(["pipeline", "--source", str(tmp_path / "empty")])
    err = capsys.readouterr().err
    assert "runs its work on the InstaBox machine" not in err
    # The operator's word is a local run: nothing is started for them.
    assert machine_up.calls == []


def test_the_repository_itself_declares_its_machine():
    """The tree this suite runs in declares cloud execution, so a chat uses it."""
    root = Path(__file__).resolve().parents[1]
    policy = P.load_policy(root)
    assert policy.declared is True, "the repository must declare .blackheart-cloud.json"
    assert policy.machine, "the declaration must name the machine"
    assert policy.require == "when_credentialed"


# --------------------------------------------------------------------------- #
# The machine comes up before any work is done
# --------------------------------------------------------------------------- #

def test_the_declared_heavy_commands_are_exactly_the_enforced_ones():
    """A declared heavy command that nobody gates would run locally in silence.

    The list and the gate are two places, so they are compared against the
    source: every name in ``HEAVY_COMMANDS`` must appear in a
    ``_refuse_local_work("<name>")`` call, and every gated command must be
    declared -- otherwise the policy describes one thing and the CLI does
    another, which is how ``driver`` came to be gated but undeclared.
    """
    import ast

    root = Path(__file__).resolve().parents[1]
    tree = ast.parse((root / "blackheart" / "cli.py").read_text(encoding="utf-8"))
    enforced = {
        node.args[0].value
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "_refuse_local_work"
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and isinstance(node.args[0].value, str)
    }
    declared = set(P.HEAVY_COMMANDS)
    assert declared - enforced == set(), "declared but not gated: see HEAVY_COMMANDS"
    assert enforced - declared == set(), "gated but not declared: add to HEAVY_COMMANDS"


def test_start_before_work_is_on_unless_switched_off():
    assert P.start_before_work({}) is True
    assert P.start_before_work({P.ENV_START_BEFORE_WORK: "1"}) is True
    assert P.start_before_work({P.ENV_START_BEFORE_WORK: "0"}) is False
    assert P.start_before_work({P.ENV_START_BEFORE_WORK: "off"}) is False


def test_the_gate_starts_a_stopped_machine_and_reports_what_it_did(
    tmp_path, monkeypatch, capsys
):
    """The box is resumed before the refusal, so the work never waits for it."""
    from blackheart.cloud.lifecycle import MachineIdentity

    import blackheart.cloud.lifecycle as lifecycle

    declare(tmp_path, {"machine": "jonathan", "require": "when_credentialed"})
    barrier = _Barrier(
        identity=MachineIdentity(
            machine_id="m_test", name="jonathan", state="running", host="ip-10-0-0-7",
            kernel="Linux 6.8.0-40-generic", checked_at="2026-12-31T23:00:00Z",
            via="start", started=True, duration_ms=22_600,
        )
    )
    monkeypatch.setattr(lifecycle, "ensure_execution_environment_ready", barrier)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(CREDENTIAL_ENV, "ibk_test_key")
    monkeypatch.delenv(P.ENV_ALLOW_LOCAL, raising=False)
    monkeypatch.delenv(P.ENV_SESSION, raising=False)
    rc = main(["hunt", "--source", str(tmp_path / "empty")])
    err = capsys.readouterr().err
    assert rc == 2
    assert barrier.calls == [("prework-hunt", "jonathan")]
    assert "machine jonathan is up and verified (started, 22600 ms; ip-10-0-0-7 Linux 6.8.0-40-generic)" in err


def test_a_machine_that_cannot_be_made_ready_is_reported_and_the_work_stops(
    tmp_path, monkeypatch, capsys
):
    from blackheart.cloud.lifecycle import TIMEOUT, MachineUnavailable

    import blackheart.cloud.lifecycle as lifecycle

    declare(tmp_path, {"machine": "jonathan", "require": "when_credentialed"})
    barrier = _Barrier(
        failure=MachineUnavailable("machine never reported running", classification=TIMEOUT)
    )
    monkeypatch.setattr(lifecycle, "ensure_execution_environment_ready", barrier)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(CREDENTIAL_ENV, "ibk_test_key")
    monkeypatch.delenv(P.ENV_ALLOW_LOCAL, raising=False)
    monkeypatch.delenv(P.ENV_SESSION, raising=False)
    rc = main(["pipeline", "--source", str(tmp_path / "empty")])
    err = capsys.readouterr().err
    assert rc == 2
    assert "the machine is not ready (timeout): machine never reported running" in err
    assert "runs its work on the InstaBox machine" in err


def test_a_barrier_bug_is_reported_and_never_becomes_a_local_run(
    tmp_path, monkeypatch, capsys
):
    import blackheart.cloud.lifecycle as lifecycle

    declare(tmp_path, {"require": "when_credentialed"})
    monkeypatch.setattr(
        lifecycle, "ensure_execution_environment_ready",
        _Barrier(failure=RuntimeError("bad response shape")),
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(CREDENTIAL_ENV, "ibk_test_key")
    monkeypatch.delenv(P.ENV_ALLOW_LOCAL, raising=False)
    monkeypatch.delenv(P.ENV_SESSION, raising=False)
    rc = main(["pipeline", "--source", str(tmp_path / "empty")])
    err = capsys.readouterr().err
    assert rc == 2
    assert "could not be started (RuntimeError: bad response shape)" in err


def test_the_prework_start_can_be_switched_off_without_allowing_local_work(
    tmp_path, monkeypatch, capsys
):
    """The switch decides whether the box is started, never where work may run."""
    declare(tmp_path, {"machine": "jonathan", "require": "when_credentialed"})
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(CREDENTIAL_ENV, "ibk_test_key")
    monkeypatch.setenv(P.ENV_START_BEFORE_WORK, "0")
    monkeypatch.delenv(P.ENV_ALLOW_LOCAL, raising=False)
    monkeypatch.delenv(P.ENV_SESSION, raising=False)
    rc = main(["pipeline", "--source", str(tmp_path / "empty")])
    err = capsys.readouterr().err
    assert rc == 2
    assert "machine is up and verified" not in err
    assert "runs its work on the InstaBox machine" in err


def test_a_required_machine_with_no_credential_refuses_and_names_the_credential(
    tmp_path, monkeypatch, capsys
):
    """``require: true`` means the box must be up, so a missing key is a refusal."""
    declare(tmp_path, {"machine": "jonathan", "require": True})
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv(CREDENTIAL_ENV, raising=False)
    monkeypatch.delenv(P.ENV_ALLOW_LOCAL, raising=False)
    monkeypatch.delenv(P.ENV_SESSION, raising=False)
    rc = main(["pipeline", "--source", str(tmp_path / "empty")])
    err = capsys.readouterr().err
    assert rc == 2
    assert "the machine is not ready (auth)" in err
    assert CREDENTIAL_ENV in err


def test_the_session_runs_the_command_in_the_spelling_the_machine_has():
    """``blackheart …`` has no console script there; the rewrite says it did it."""
    from blackheart.cloud.session import remote_command

    assert remote_command("blackheart hunt --source tests/fixtures/solvency") == (
        "python3 -m blackheart hunt --source tests/fixtures/solvency",
        "the machine has no `blackheart` console script: it runs `python3 -m blackheart`",
    )
    assert remote_command("blackheart version")[0] == "python3 -m blackheart version"
    # Anything else is the operator's own command and is never touched.
    assert remote_command("python3 -m blackheart hunt") == ("python3 -m blackheart hunt", "")
    assert remote_command("./scripts/run.sh") == ("./scripts/run.sh", "")
    assert remote_command("pytest tests/ -q") == ("pytest tests/ -q", "")
