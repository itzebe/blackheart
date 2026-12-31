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
    declare(tmp_path, {"machine": "jonathan", "require": "when_credentialed"})
    message = P.require_cloud_execution("pipeline", CRED, start=tmp_path)
    assert message is not None
    assert "blackheart cloud session -- blackheart pipeline" in message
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


def test_cli_refuses_a_heavy_command_locally_and_names_the_session(tmp_path, monkeypatch, capsys):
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


def test_cli_lets_the_command_through_when_the_operator_says_so(tmp_path, monkeypatch, capsys):
    declare(tmp_path, {"machine": "jonathan", "require": "when_credentialed"})
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(CREDENTIAL_ENV, "ibk_test_key")
    monkeypatch.setenv(P.ENV_ALLOW_LOCAL, "1")
    main(["pipeline", "--source", str(tmp_path / "empty")])
    err = capsys.readouterr().err
    assert "runs its work on the InstaBox machine" not in err


def test_the_repository_itself_declares_its_machine():
    """The tree this suite runs in declares cloud execution, so a chat uses it."""
    root = Path(__file__).resolve().parents[1]
    policy = P.load_policy(root)
    assert policy.declared is True, "the repository must declare .blackheart-cloud.json"
    assert policy.machine, "the declaration must name the machine"
    assert policy.require == "when_credentialed"
