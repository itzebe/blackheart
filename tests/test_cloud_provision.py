"""``blackheart cloud provision``: the machine's toolchain, chunked and resumable.

A synced tree without its engines is a run that ends `INCOMPLETE` for a reason
that has nothing to do with the target. The plan here installs one engine per
call and the scanners in small batches -- each under the API's per-command
ceiling -- verifies from the machine's own answer, and reports `READY` only when
nothing is missing.
"""

from __future__ import annotations

import json

import pytest

from blackheart.cloud import provision as P


class FakeRunner:
    """The slice of ``CloudRunner`` the plan uses, with a simulated toolchain."""

    def __init__(self, *, engines=None, tools=None, fail=(), timeout=(), marker=None,
                 toolchain=None, silent=False):
        self.machine_name = "box"
        self.remote_dir = "/data/home/.blackheart/engagements/provision"
        self.engines = dict(engines or {n: "MISSING" for n in P.engine_names()})
        self.toolchain = dict(toolchain or {"forge": "VERSION_MISMATCH", "solc": "INSTALLED"})
        self.tools = list(tools or [])
        self.fail = set(fail)
        self.timeout = set(timeout)
        self.files: dict = {} if marker is None else {P.MARKER_REL: marker}
        self.commands: list = []
        self.silent = silent

    # -- the surface the plan uses -------------------------------------- #
    def execute(self, cmd, *, cwd=None, envs=None, timeout_seconds=None, check=False):
        self.commands.append(cmd)

        class _Result:
            ok = True
            exit_code = 0
            stdout = ""
            stderr = ""
            timed_out = False
            duration_ms = 1

        res = _Result()
        if self.silent:
            res.exit_code = 1
            res.stdout = ""
            return res
        for needle in self.timeout:
            if needle in cmd:
                res.timed_out = True
                res.exit_code = 1
                return res
        for needle in self.fail:
            if needle in cmd:
                res.exit_code = 1
                res.stderr = f"{needle} failed"
                return res

        if "engines doctor" in cmd:
            res.stdout = json.dumps({
                "engines": [{"name": n, "state": s} for n, s in sorted(self.engines.items())],
                "bytecode_tools": [],
                "toolchain": [{"name": n, "state": s} for n, s in sorted(self.toolchain.items())],
            })
        elif "engines bootstrap --engine" in cmd:
            name = cmd.rsplit("--engine", 1)[1].strip()
            self.engines[name] = "OK"
            res.stdout = f"installed {name}"
        elif "from blackheart.tools import ToolRegistry" in cmd:
            res.stdout = json.dumps({
                "missing": list(self.tools),
                "summary": {"missing": len(self.tools), "functional": 3},
            })
        elif "tools install" in cmd:
            names = cmd.split("tools install", 1)[1].split()
            self.tools = [t for t in self.tools if t not in names]
            res.stdout = "ok"
        elif cmd.startswith("cat ") and P.MARKER_REL in cmd:
            if P.MARKER_REL in self.files:
                res.stdout = self.files[P.MARKER_REL]
            else:
                res.exit_code = 0  # `|| true`
        elif cmd.startswith("mkdir -p") and P.MARKER_REL in cmd:
            import re

            quoted = re.findall(r"'([^']*)'", cmd)
            self.files[P.MARKER_REL] = max(quoted, key=len) if quoted else "{}"
            res.stdout = ""
        else:
            res.stdout = "ok"
        return res

    def put_artifact(self, name, data):  # pragma: no cover - not used by the plan
        raise AssertionError("the plan must not upload anything")


def test_engine_names_come_from_the_manifest():
    manifest = {"engines": {"slither": {}, "halmos": {}}, "bytecode_tools": {"heimdall": {}}}
    assert P.engine_names(manifest) == ["slither", "halmos", "heimdall"]


def test_parse_doctor_reads_every_section_after_a_header():
    text = ('toolchain doctor\n{"engines": [{"name": "slither", "state": "OK"},'
            ' {"name": "wake", "state": "MISSING"}],'
            ' "bytecode_tools": [{"name": "heimdall", "state": "MISSING"}],'
            ' "toolchain": [{"name": "forge", "state": "VERSION_MISMATCH"}]}')
    sections = P.parse_doctor(text)
    assert sections["engines"] == {"slither": "OK", "wake": "MISSING"}
    assert sections["bytecode_tools"] == {"heimdall": "MISSING"}
    assert sections["toolchain"] == {"forge": "VERSION_MISMATCH"}


def test_parse_tools_reads_the_inventory():
    text = json.dumps({"missing": ["bandit"], "summary": {"missing": 1}})
    missing, summary = P.parse_tools(text)
    assert missing == ["bandit"] and summary == {"missing": 1}


def test_a_full_volume_is_cleaned_before_a_build():
    class _Full:
        remote_dir = "/data/home/.blackheart/engagements/provision"
        machine_name = "box"

        def __init__(self):
            self.commands = []

        def execute(self, command, *, cwd=None, envs=None, timeout_seconds=None, check=False):
            self.commands.append(command)

            class R:
                exit_code = 0
                stdout = "free_kb=100\nfreed_kb=9000000"
                stderr = ""
                timed_out = False

            return R()

    runner = _Full()
    said = []
    step = P._ensure_headroom(runner, timeout_s=60, say=said.append)
    assert step.status == "PRESENT"
    assert "go clean -modcache" in runner.commands[0]
    assert "pip cache purge" in runner.commands[0]
    assert "freed 8789 MiB" in step.reason


def test_a_machine_that_did_not_answer_is_blocked_never_ready():
    # Every command answered "no module named blackheart" (a session provisioned
    # before its sync): nothing parsed, so nothing is known -- and an empty
    # `missing` must not read as READY.
    runner = FakeRunner(engines={}, tools=[], silent=True)
    report = P.provision_machine(runner)
    assert report.status == "BLOCKED"
    assert report.ready is False
    assert any("did not answer" in n for n in report.notes)


def test_a_plan_with_tools_still_missing_does_not_block_the_session():
    # An unbuildable optional tool (wake and mythril on Python 3.13) must not
    # stop the work: the run proceeds and its own verdict reports the gap.
    report = P.ProvisionReport(machine="box", workspace="/w",
                               status="INCOMPLETE", missing=["engine:wake", "myth"])
    may_run, reason = P.session_may_run(report)
    assert may_run is True
    assert "engine:wake" in reason and "incomplete model" in reason

    ready = P.ProvisionReport(machine="box", workspace="/w", status="READY")
    assert P.session_may_run(ready) == (True, "")

    blocked = P.ProvisionReport(machine="box", workspace="/w", status="BLOCKED")
    may_run, reason = P.session_may_run(blocked)
    assert may_run is False
    assert "nothing is known" in reason


def test_the_marker_lives_on_the_persistent_home_not_in_the_synced_tree():
    # A new engagement is a new directory, so a marker inside the tree would
    # never be found again; the home persists across engagements.
    assert P.MARKER_REL.startswith("$HOME/")
    assert "/repo/" not in P.MARKER_REL


def test_a_ready_machine_runs_no_install_and_reports_ready():
    runner = FakeRunner(engines={n: "OK" for n in P.engine_names()}, tools=[])
    report = P.provision_machine(runner)
    assert report.status == "READY"
    # No engine needed installing; the off-pin forge is attempted and reported.
    assert not any("engines bootstrap --engine" in c and "forge" not in c
                   for c in runner.commands)
    assert not any("tools install" in c for c in runner.commands)
    assert report.missing == []
    assert report.pinned_off == ["forge"]
    assert any("install.sh --core" in note for note in report.notes)


def test_each_missing_engine_is_installed_in_its_own_call():
    runner = FakeRunner(engines={n: "MISSING" for n in P.engine_names()})
    report = P.provision_machine(runner)
    bootstraps = [c for c in runner.commands if "engines bootstrap --engine" in c
                  and not any(tc in c for tc in ("forge", "solc"))]
    assert len(bootstraps) == len(P.engine_names())
    assert all(f"--engine {name}" in " ".join(bootstraps) for name in P.engine_names())
    assert report.status == "READY"
    assert report.engines and all(s == "OK" for s in report.engines.values())


def test_missing_scanners_are_installed_in_small_batches():
    tools = ["bandit", "pip-audit", "njsscan", "retire", "cppcheck", "clang-tidy"]
    runner = FakeRunner(engines={n: "OK" for n in P.engine_names()}, tools=list(tools))
    report = P.provision_machine(runner)
    installs = [c for c in runner.commands if "tools install" in c]
    assert len(installs) == 2  # 4 + 2, never one call for everything
    assert "bandit" in installs[0] and "clang-tidy" in installs[1]
    assert report.status == "READY"
    assert report.tools.get("missing") == 0


def test_a_step_that_times_out_is_named_and_the_plan_continues():
    runner = FakeRunner(
        engines={n: "MISSING" for n in P.engine_names()},
        timeout={"--engine slither"},
    )
    report = P.provision_machine(runner, per_step_timeout_s=1)
    timed = [s for s in report.steps if s.status == "TIMED_OUT"]
    assert [s.name for s in timed] == ["engine slither"]
    # The other engines still ran.
    assert any("--engine halmos" in c for c in runner.commands)
    # A timed-out install did not land, so the machine is not READY -- the
    # verdict names it instead of reading as a success.
    assert report.status == "INCOMPLETE"
    assert report.missing == ["engine:slither"]


def test_a_tool_that_did_not_land_is_missing_not_installed():
    runner = FakeRunner(engines={n: "OK" for n in P.engine_names()}, tools=["bandit"])
    runner.fail = {"tools install bandit"}  # the install fails and the tool stays missing

    original = runner.execute

    def execute(cmd, **kwargs):
        res = original(cmd, **kwargs)
        if "tools install" in cmd:
            runner.tools = ["bandit"]  # did not land
        return res

    runner.execute = execute
    report = P.provision_machine(runner)
    assert report.status == "INCOMPLETE"
    assert report.missing == ["bandit"]
    assert any(s.status == "FAILED" for s in report.steps)


def test_the_budget_stops_the_plan_and_never_reads_as_ready():
    ticks = iter(range(0, 10_000, 100))

    runner = FakeRunner(engines={n: "MISSING" for n in P.engine_names()})
    report = P.provision_machine(runner, max_seconds=150, clock=lambda: next(ticks))
    skipped = [s for s in report.steps if s.status == "SKIPPED"]
    assert skipped and "budget" in skipped[0].reason
    assert report.status == "INCOMPLETE"


def test_plan_only_runs_nothing_and_names_the_commands():
    runner = FakeRunner(engines={n: "MISSING" for n in P.engine_names()}, tools=["bandit"])
    report = P.provision_machine(runner, install=False)
    assert report.status == "PLAN"
    assert not any("bootstrap" in c or "tools install" in c for c in runner.commands)
    assert report.missing


def test_the_remote_installer_flag_is_only_passed_when_asked():
    runner = FakeRunner(engines={n: "OK" for n in P.engine_names()}, tools=["trivy"])
    P.provision_machine(runner)
    assert not any("--allow-remote-installer" in c for c in runner.commands)

    runner2 = FakeRunner(engines={n: "OK" for n in P.engine_names()}, tools=["trivy"])
    P.provision_machine(runner2, allow_remote_installer=True)
    assert any("--allow-remote-installer" in c for c in runner2.commands)


def test_the_marker_records_a_ready_plan_and_is_read_back():
    runner = FakeRunner(engines={n: "OK" for n in P.engine_names()}, tools=[])
    assert P.marker_is_current(runner) is False
    report = P.provision_machine(runner)
    P.write_marker(runner, report)
    assert P.marker_is_current(runner) is True
    assert P.read_marker(runner)["status"] == "READY"


def test_a_marker_from_another_plan_is_not_current():
    runner = FakeRunner(engines={n: "OK" for n in P.engine_names()},
                        marker=json.dumps({"status": "READY", "plan_digest": "old"}))
    assert P.marker_is_current(runner) is False


def test_the_plan_digest_changes_with_the_manifest(monkeypatch, tmp_path):
    first = P.plan_digest()
    assert len(first) == 64
    # A different version string must produce a different digest.
    import blackheart

    monkeypatch.setattr(blackheart, "__version__", "0.0.0-different")
    assert P.plan_digest() != first


def test_render_names_what_changed_and_what_is_missing():
    runner = FakeRunner(engines={n: "MISSING" for n in P.engine_names()}, tools=["bandit"])
    report = P.provision_machine(runner)
    text = P.render(report)
    assert "toolchain READY" in text
    assert "INSTALLED" in text


# --------------------------------------------------------------------------- #
# On the CLI
# --------------------------------------------------------------------------- #

@pytest.fixture()
def fake_api(monkeypatch, tmp_path):
    import hashlib
    import urllib.parse

    from blackheart.cloud import InstaBoxClient

    class Api:
        def __init__(self):
            self.machine = {"id": "m_test", "name": "box", "state": "running",
                            "desiredState": "running",
                            "spec": {"vcpus": 4, "memMiB": 8192, "persistentDiskGiB": 20},
                            "storage": {"mountPath": "/data", "sizeGiB": 20},
                            "template": {"id": "agent-browser"}, "guestUser": "user"}
            self.files: dict = {}
            self.execs: list = []
            self.installed: set = set()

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
                    return 201, json.dumps({"path": target, "size": len(body),
                                            "sha256": hashlib.sha256(body).hexdigest()}).encode()
                if tail == "/files/content":
                    target = query["path"][0]
                    if target not in self.files:
                        return 404, json.dumps({"error": {"code": "not_found"}}).encode()
                    return 200, self.files[target]
            return 404, json.dumps({"error": {"code": "not_found"}}).encode()

        def _exec(self, body):
            cmd = body.get("cmd", "")
            self.execs.append(cmd)
            if "BLACKHEART_READY" in cmd:
                out = "BLACKHEART_READY fake-box 6.1.0-fake\n"
            elif "engines doctor" in cmd:
                out = json.dumps({"engines": [
                    {"name": n, "state": "OK" if n in self.installed else "MISSING"}
                    for n in P.engine_names()]})
            elif "from blackheart.tools import ToolRegistry" in cmd:
                out = json.dumps({"missing": [], "summary": {"functional": 3}})
            elif "engines bootstrap --engine" in cmd:
                self.installed.add(cmd.rsplit("--engine", 1)[1].strip())
                out = "installed\n"
            elif cmd.startswith("mkdir -p") and P.MARKER_REL in cmd:
                import re

                quoted = re.findall(r"'([^']*)'", cmd)
                self.files[P.MARKER_REL] = max(quoted, key=len) if quoted else "{}"
                out = ""
            elif cmd.startswith("cat ") and P.MARKER_REL in cmd:
                out = self.files.get(P.MARKER_REL, "")
            elif "SYNCED" in cmd:
                out = "SYNCED\n"
            else:
                out = "ok\n"
            return 200, json.dumps({"stdout": out, "stderr": "", "exitCode": 0,
                                    "timedOut": False, "truncated": False,
                                    "oomKilled": False, "durationMs": 3}).encode()

    api = Api()
    monkeypatch.setenv("INSTABOX_API_KEY", "ibk_test_key")
    monkeypatch.setenv("BLACKHEART_CLOUD_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("BLACKHEART_CLOUD_MACHINE", "box")
    monkeypatch.setattr(
        "blackheart.cli._cloud_client",
        lambda cfg: (InstaBoxClient("https://api.instabox.sh", "ibk_test_key",
                                    transport=api.transport), 0),
    )
    return api


def test_cli_provision_plan_reports_and_runs_no_install(fake_api, tmp_path, capsys):
    from blackheart.cli import main

    repo = tmp_path / "repo"
    (repo / "blackheart").mkdir(parents=True)
    (repo / "pyproject.toml").write_text("[project]\n")
    rc = main(["cloud", "provision", "--repo", str(repo), "--plan"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "toolchain PLAN" in out
    assert not any("engines bootstrap" in c for c in fake_api.execs)


def test_cli_provision_installs_then_the_marker_makes_the_next_call_free(fake_api, tmp_path, capsys):
    from blackheart.cli import main

    repo = tmp_path / "repo"
    (repo / "blackheart").mkdir(parents=True)
    rc = main(["cloud", "provision", "--repo", str(repo)])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert any("engines bootstrap --engine" in c for c in fake_api.execs)
    first = len(fake_api.execs)

    rc = main(["cloud", "provision", "--repo", str(repo)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "already reports READY" in out or "READY for plan" in out
    # The second run did not install anything again.
    assert len([c for c in fake_api.execs[first:] if "bootstrap" in c]) == 0


def test_a_failed_step_carries_its_stderr_so_the_cause_is_readable():
    """A step that fails often says nothing on stdout.

    Measured: `engines bootstrap --engine wake` exited 1 with an empty tail and
    the cause (pip could not find `Python.h`) was only on stderr, so the report
    named the step but not the reason.
    """
    runner = FakeRunner(fail=["engines bootstrap"])
    report = P.provision_machine(runner, install=True)

    step = next(s for s in report.steps if s.name == "engine slither")
    assert step.status == "FAILED"
    assert "[stderr]" in step.tail, step.tail
    assert "engines bootstrap failed" in step.tail, step.tail


def test_a_doctor_that_does_not_answer_is_blocked_not_ready():
    """No answer is an unknown machine, never a provisioned one."""
    runner = FakeRunner(silent=True)
    report = P.provision_machine(runner, install=True)
    assert report.status == "BLOCKED"
    assert not report.ready
    assert any("did not answer" in note for note in report.notes), report.notes
