"""``blackheart cloud session``: this repository's work, run on the machine.

The session is the one command that makes "the work runs on the machine" literal:
it syncs the working tree, runs the command there with the tree on
``PYTHONPATH``, and fetches the artifacts the run declares. These tests pin the
archive's contents (the package directory must survive, the private store must
not), the refusal of an oversized tree, the environment the remote run gets (no
credential), and one end-to-end CLI run against a fake API.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
import urllib.parse
from pathlib import Path

import pytest

from blackheart.cli import main
from blackheart.cloud import InstaBoxClient
from blackheart.cloud.policy import ENV_ALLOW_LOCAL, ENV_SESSION
from blackheart.cloud.session import (
    MAX_ARCHIVE_BYTES,
    build_archive,
    run_session,
    session_env,
    sync_repo,
)


# --------------------------------------------------------------------------- #
# The archive
# --------------------------------------------------------------------------- #

def make_tree(root: Path) -> Path:
    (root / "blackheart" / "research").mkdir(parents=True)
    (root / "blackheart" / "research" / "__init__.py").write_text("ResearchMemory = 1\n")
    (root / "blackheart" / "__init__.py").write_text("__version__ = '9.9.9'\n")
    (root / "research" / "private").mkdir(parents=True)
    (root / "research" / "private" / "finding.md").write_text("private\n")
    (root / "vendor" / "dep").mkdir(parents=True)
    (root / "vendor" / "dep" / "lib.sol").write_text("// dep\n")
    (root / "tests" / "__pycache__").mkdir(parents=True)
    (root / "tests" / "__pycache__" / "x.pyc").write_text("junk")
    (root / "tests" / "test_x.py").write_text("def test_x(): pass\n")
    (root / "pyproject.toml").write_text("[project]\nname = 'blackheart'\n")
    return root


def names_of(data: bytes) -> list:
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        return tar.getnames()


def test_the_archive_keeps_the_package_directory_and_drops_the_private_store(tmp_path):
    root = make_tree(tmp_path)
    data, sync = build_archive(root)
    names = names_of(data)

    # The package's own `research` module is code the model imports: it stays.
    assert "blackheart/research/__init__.py" in names
    # The root-level private store and vendored dependencies do not travel.
    assert not any(n.startswith("research/") for n in names)
    assert not any(n.startswith("vendor/") for n in names)
    # Interpreter state is dropped at any depth.
    assert not any("__pycache__" in n for n in names)
    assert "tests/test_x.py" in names
    assert sync.files >= 4
    assert sync.archive_sha256 == hashlib.sha256(data).hexdigest()


def test_an_oversized_tree_is_refused_not_truncated(tmp_path, monkeypatch):
    from blackheart.cloud import CloudError

    import os

    root = make_tree(tmp_path)
    # Incompressible, so the archive really is larger than the cap.
    (root / "big.bin").write_bytes(os.urandom(400_000))
    monkeypatch.setattr("blackheart.cloud.session.MAX_ARCHIVE_BYTES", 1024)
    with pytest.raises(CloudError) as excinfo:
        build_archive(root)
    assert "sync cap" in str(excinfo.value)


def test_the_cap_is_generous_enough_for_this_repository():
    assert MAX_ARCHIVE_BYTES >= 64 * 1024 * 1024


# --------------------------------------------------------------------------- #
# The runner contract
# --------------------------------------------------------------------------- #

class FakeRunner:
    """The slice of ``CloudRunner`` the session uses, with its calls recorded."""

    def __init__(self, remote_dir="/data/home/.blackheart/engagements/e1"):
        self.remote_dir = remote_dir
        self.machine_id = "m_test"
        self.machine_name = "box"
        self.uploaded: dict = {}
        self.execs: list = []

    def put_artifact(self, name, data):
        self.uploaded[name] = data
        return {"path": f"{self.remote_dir}/{name}",
                "sha256": hashlib.sha256(data).hexdigest()}

    def execute(self, cmd, *, cwd=None, envs=None, timeout_seconds=None, check=False):
        self.execs.append({"cmd": cmd, "cwd": cwd, "envs": envs or {}})

        class _Result:
            ok = True
            exit_code = 0
            stdout = ("SYNCED\n" if "SYNCED" in cmd
                      else "STARTED\n" if "echo STARTED" in cmd else "ok\n")
            stderr = ""
            duration_ms = 3
            timed_out = False

        return _Result()


def test_the_session_environment_carries_no_credential():
    env = session_env(FakeRunner())
    assert env["PYTHONPATH"] == "/data/home/.blackheart/engagements/e1/repo"
    assert env[ENV_SESSION] == "1"
    assert env[ENV_ALLOW_LOCAL] == "0"
    assert not any("KEY" in k or "TOKEN" in k for k in env)


def test_sync_uploads_verifies_and_extracts_into_the_engagement(tmp_path):
    runner = FakeRunner()
    sync = sync_repo(runner, make_tree(tmp_path))
    assert sync.remote_path.endswith("repo.tar.gz")
    assert "repo.tar.gz" in runner.uploaded
    extract = [e for e in runner.execs if "tar -xzf" in e["cmd"]]
    assert extract, "the archive must be extracted on the machine"
    assert "mkdir -p repo" in extract[0]["cmd"]


def test_run_session_runs_in_the_synced_repository(tmp_path):
    runner = FakeRunner()
    res, sync = run_session(runner, make_tree(tmp_path), "python3 -m blackheart version")
    assert res.exit_code == 0
    last = runner.execs[-1]
    assert last["cmd"] == "python3 -m blackheart version"
    assert last["cwd"] == f"{runner.remote_dir}/repo"
    assert last["envs"][ENV_SESSION] == "1"
    assert sync.files >= 4


# --------------------------------------------------------------------------- #
# End to end over the CLI, against a fake API
# --------------------------------------------------------------------------- #

class FakeApi:
    """The routes a session uses: machines, exec, file upload/download."""

    def __init__(self):
        self.machine = {
            "id": "m_test", "name": "box", "state": "running",
            "desiredState": "running",
            "spec": {"vcpus": 4, "memMiB": 8192, "persistentDiskGiB": 20},
            "storage": {"mountPath": "/data", "sizeGiB": 20, "persistent": True},
            "template": {"id": "agent-browser"}, "guestUser": "user",
        }
        self.files: dict = {}
        self.execs: list = []
        self.run_exit = None      # the detached run's exit code, once it finished
        self.run_log = ""

    def transport(self, method, url, headers, body, timeout):
        parts = urllib.parse.urlparse(url)
        path, query = parts.path, urllib.parse.parse_qs(parts.query)
        if path == "/v1/me":
            return 200, json.dumps({"login": "tester"}).encode()
        if path == "/v1/machines":
            return 200, json.dumps([self.machine]).encode()
        if path.startswith("/v1/machines/m_test"):
            tail = path[len("/v1/machines/m_test"):]
            if tail == "":
                return 200, json.dumps(self.machine).encode()
            if tail == "/exec" and method == "POST":
                return self._exec(json.loads(body.decode()))
            if tail == "/files" and method == "PUT":
                target = query["path"][0]
                self.files[target] = body
                return 201, json.dumps({
                    "path": target, "size": len(body),
                    "sha256": hashlib.sha256(body).hexdigest(),
                }).encode()
            if tail == "/files/content":
                target = query["path"][0]
                if target not in self.files:
                    return 404, json.dumps({"error": {"code": "not_found"}}).encode()
                return 200, self.files[target]
        return 404, json.dumps({"error": {"code": "not_found"}}).encode()

    def _exec(self, body):
        cmd = body.get("cmd", "")
        self.execs.append({"cmd": cmd, "cwd": body.get("cwd"), "envs": body.get("envs") or {}})
        if "BLACKHEART_EXIT=" in cmd:
            value = "RUNNING" if self.run_exit is None else str(self.run_exit)
            stdout = f"BLACKHEART_EXIT={value}\n{self.run_log}"
        elif "BLACKHEART_READY" in cmd:
            stdout = "BLACKHEART_READY fake-box 6.1.0-fake\n"
        elif cmd.startswith("sha256sum"):
            target = cmd.split("'")[1] if "'" in cmd else cmd.split()[-1]
            data = self.files.get(target, b"")
            stdout = f"{hashlib.sha256(data).hexdigest()}  {target}\n"
        elif "SYNCED" in cmd:
            stdout = "SYNCED\n"
        elif "echo STARTED" in cmd:
            stdout = "STARTED\n"
        elif "python3 -m blackheart version" in cmd:
            stdout = "blackheart 9.9.9 (python 3.13.5, Linux-fake)\n"
        else:
            stdout = "ok\n"
        return 200, json.dumps({
            "stdout": stdout, "stderr": "", "exitCode": 0, "timedOut": False,
            "truncated": False, "oomKilled": False, "durationMs": 4,
        }).encode()


@pytest.fixture()
def fake_api(monkeypatch, tmp_path):
    """A fake API wired into the CLI, with the cloud environment isolated."""
    api = FakeApi()
    monkeypatch.setenv("INSTABOX_API_KEY", "ibk_test_key")
    monkeypatch.setenv("BLACKHEART_CLOUD_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("BLACKHEART_CLOUD_MACHINE", "box")
    monkeypatch.setattr(
        "blackheart.cli._cloud_client",
        lambda cfg: (InstaBoxClient("https://api.instabox.sh", "ibk_test_key",
                                    transport=api.transport), 0),
    )
    return api


def test_the_cli_session_syncs_runs_and_fetches_an_artifact(tmp_path, monkeypatch, capsys):
    api = FakeApi()
    repo = make_tree(tmp_path / "repo")

    monkeypatch.setenv("INSTABOX_API_KEY", "ibk_test_key")
    monkeypatch.setenv("BLACKHEART_CLOUD_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("BLACKHEART_CLOUD_MACHINE", "box")
    monkeypatch.setenv("BLACKHEART_ALLOW_LOCAL", "0")
    monkeypatch.delenv(ENV_SESSION, raising=False)
    monkeypatch.setattr(
        "blackheart.cli._cloud_client",
        lambda cfg: (InstaBoxClient("https://api.instabox.sh", "ibk_test_key",
                                    transport=api.transport), 0),
    )
    # The artifact the run "writes" on the machine.
    api.files["/data/home/.blackheart/engagements/sess-test/repo/out.txt"] = b"payload\n"

    rc = main([
        "cloud", "session", "--engagement", "sess-test", "--repo", str(repo),
        "--artifact",
        "/data/home/.blackheart/engagements/sess-test/repo/out.txt:out.txt",
        "--", "python3 -m blackheart version",
    ])
    out = capsys.readouterr().out
    assert rc == 0
    assert "session sess-test" in out
    assert "synced" in out and "file(s)" in out
    assert "blackheart 9.9.9" in out
    assert "verified=True" in out
    # The archive was uploaded and the command ran in the synced tree.
    assert any(p.endswith("repo.tar.gz") for p in api.files)
    ran = [e for e in api.execs if e["cmd"] == "python3 -m blackheart version"]
    assert ran and ran[0]["cwd"].endswith("/repo")
    assert ran[0]["envs"][ENV_SESSION] == "1"


def test_the_cli_session_refuses_without_a_credential(tmp_path, monkeypatch, capsys):
    repo = make_tree(tmp_path / "repo")
    monkeypatch.delenv("INSTABOX_API_KEY", raising=False)
    rc = main(["cloud", "session", "--repo", str(repo), "--", "python3 -m blackheart version"])
    err = capsys.readouterr().err
    assert rc == 3
    assert "no InstaBox credential" in err


def test_the_cli_session_needs_a_command(tmp_path, monkeypatch, capsys):
    repo = make_tree(tmp_path / "repo")
    monkeypatch.setenv("INSTABOX_API_KEY", "ibk_test_key")
    rc = main(["cloud", "session", "--repo", str(repo)])
    assert rc == 1
    assert "needs a command" in capsys.readouterr().err


# --------------------------------------------------------------------------- #
# A run longer than one exec call: detach, then read the truth
# --------------------------------------------------------------------------- #

def test_a_detached_run_survives_the_exec_ceiling(tmp_path):
    from blackheart.cloud.session import RUN_EXIT, RUN_LOG, start_detached

    runner = FakeRunner()
    started, sync = start_detached(runner, make_tree(tmp_path), "python3 -m blackheart hunt --target x")
    assert started["started"] is True
    assert started["log"].endswith(RUN_LOG)
    assert started["exit_file"].endswith(RUN_EXIT)
    launch = runner.execs[-1]
    # It is started in the background, writes its log and its exit code, and the
    # call returns immediately -- so a 40-minute search is not cut off at 600 s.
    assert "nohup sh" in launch["cmd"]
    assert "> /dev/null 2>&1 &" in launch["cmd"]
    assert launch["cwd"] == f"{runner.remote_dir}/repo"
    assert sync.files >= 4


def test_the_detached_command_survives_quoting(tmp_path):
    from blackheart.cloud.session import start_detached

    runner = FakeRunner()
    command = "python3 -m blackheart ground --self && echo 'done: it worked'"
    start_detached(runner, make_tree(tmp_path), command)
    launch = runner.execs[-1]
    # The command is written verbatim into run.cmd, single quotes and all.
    assert "'\\''done: it worked'\\'''" in launch["cmd"]


def test_read_run_status_reports_running_then_the_exit_code():
    from blackheart.cloud.session import read_run_status

    class Running(FakeRunner):
        def execute(self, cmd, **kwargs):
            self.execs.append({"cmd": cmd, "cwd": kwargs.get("cwd"), "envs": {}})

            class R:
                stdout = "BLACKHEART_EXIT=RUNNING\nstill working\n"
                stderr = ""
                exit_code = 0
                timed_out = False
                duration_ms = 1

            return R()

    state = read_run_status(Running())
    assert state["status"] == "RUNNING"
    assert "still working" in state["tail"]

    class Done(FakeRunner):
        def execute(self, cmd, **kwargs):
            class R:
                stdout = "BLACKHEART_EXIT=0\nREPRODUCED\n"
                stderr = ""
                exit_code = 0
                timed_out = False
                duration_ms = 1

            return R()

    state = read_run_status(Done())
    assert state == {"status": "DONE", "exit_code": 0, "tail": "REPRODUCED"}


def test_the_cli_status_reports_a_detached_run(fake_api, capsys):
    from blackheart.cli import main

    fake_api.run_exit = 0
    fake_api.run_log = "REPRODUCED: VulnerableBank:solvency\n"
    rc = main(["cloud", "session", "--engagement", "e1", "--status"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "DONE" in out and "exit 0" in out
    assert "REPRODUCED" in out


def test_the_cli_status_says_running_while_it_runs(fake_api, capsys):
    from blackheart.cli import main

    rc = main(["cloud", "session", "--engagement", "e1", "--status"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "RUNNING" in out


def test_the_cli_detach_starts_and_returns(fake_api, tmp_path, capsys):
    from blackheart.cli import main

    repo = make_tree(tmp_path / "repo")
    rc = main(["cloud", "session", "--engagement", "e2", "--repo", str(repo),
               "--detach", "--", "python3 -m blackheart hunt --target x"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "detached session e2" in out
    assert "--status" in out
    assert any("nohup sh" in c["cmd"] for c in fake_api.execs)
