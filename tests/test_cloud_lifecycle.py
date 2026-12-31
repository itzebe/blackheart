"""Tests for the machine lifecycle manager and the pre-task barrier.

The network is the only thing replaced: the real client, the real lifecycle
manager, the real lock and the real event ledger all run. The fake implements
the routes the official documentation publishes -- ``GET /v1/machines``,
``GET /v1/machines/{id}``, ``POST /v1/machines/{id}/wake``,
``POST /v1/machines/{id}/start`` (202 + operation), ``GET /v1/operations/{id}``
and ``POST /v1/machines/{id}/exec`` -- with their documented shapes and errors,
so a test cannot pass by mocking the logic under test.

Numbering follows the mission's mandatory list; each test names the case it
covers. Nothing here is a real InstaBox call: the live verification is a separate
report (`docs/CLOUD_EXECUTION.md`), never inferred from these.
"""

from __future__ import annotations

import json
import threading
import urllib.parse
from pathlib import Path

import pytest

from blackheart.cloud import (
    CloudConfig,
    InstaBoxClient,
    MachineNotReady,
    new_idempotency_key,
)
from blackheart.cloud import lifecycle as L
from blackheart.cloud.run import CloudRunner, new_engagement_id

MACHINE_ID = "m_agq45fy6ywysgwnx6yhqnybgsa"
MACHINE_NAME = "jonathan"


# --------------------------------------------------------------------------- #
# The fake machine
# --------------------------------------------------------------------------- #

class FakeClock:
    """Time that advances only when the code under test waits."""

    def __init__(self) -> None:
        self.t = 1000.0
        self.slept = 0.0

    def clock(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.slept += seconds
        self.t += max(0.0, float(seconds))


class FakeJonathan:
    """An in-process stand-in for api.instabox.sh, lifecycle routes included."""

    def __init__(
        self,
        state: str = "running",
        *,
        exec_ok: bool = True,
        auth_status: int = 200,
        network: bool = False,
        mode: str = "ok",          # ok | hang | op_fail
        ticks_to_run: int = 2,
        wake_conflict: bool = False,
        start_conflict: bool = False,
        host: str = "instabox-jonathan",
        kernel: str = "6.18.60-instabox",
    ) -> None:
        self.state = state
        self.exec_ok = exec_ok
        self.auth_status = auth_status
        self.network = network
        self.mode = mode
        self.ticks_to_run = ticks_to_run
        self.wake_conflict = wake_conflict
        self.start_conflict = start_conflict
        self.host = host
        self.kernel = kernel

        self.requests: list[dict] = []
        self.execs: list[str] = []
        self.operations: dict[str, dict] = {}
        self.start_count = 0
        self.wake_count = 0
        self.ticks = 0
        self.files: dict[str, bytes] = {}

    # -- helpers ------------------------------------------------------------ #

    def machine(self) -> dict:
        return {
            "id": MACHINE_ID,
            "name": MACHINE_NAME,
            "state": self.state,
            "desiredState": "running",
            "spec": {"vcpus": 4, "memMiB": 8192, "persistentDiskGiB": 20},
            "storage": {"mountPath": "/data", "sizeGiB": 20, "persistent": True},
            "template": {"id": "agent-browser"},
            "guestUser": "user",
        }

    def tick(self) -> None:
        """Advance an in-flight start, as the control plane would."""
        if self.state not in ("starting", "resuming"):
            return
        self.ticks += 1
        if self.mode == "hang":
            return
        if self.mode == "op_fail" and self.ticks >= 2:
            self.state = "stopped"
            for op in self.operations.values():
                op["state"] = "failed"
                op["error"] = {"code": "boot_failed", "message": "boot hook blocked"}
            return
        if self.ticks >= self.ticks_to_run:
            self.state = "running"
            for op in self.operations.values():
                op["state"] = "succeeded"

    def posts(self, suffix: str) -> list[dict]:
        return [
            r for r in self.requests
            if r["method"] == "POST" and urllib.parse.urlparse(r["url"]).path.endswith(suffix)
        ]

    # -- the transport ------------------------------------------------------ #

    def transport(self, method, url, headers, body, timeout):
        parsed = urllib.parse.urlparse(url)
        path = parsed.path
        self.requests.append({
            "method": method, "path": path, "url": url,
            "headers": dict(headers),
            "body": json.loads(body) if body else None,
        })

        if self.network:
            raise OSError("connection reset by peer")
        if self.auth_status != 200:
            return self.auth_status, json.dumps(
                {"error": {"code": "invalid_key", "message": "bad key",
                           "requestId": "r1", "retryable": False}}
            ).encode()

        parts = [p for p in path.split("/") if p]

        if parts == ["v1", "me"]:
            return 200, json.dumps({"login": "itzebe"}).encode()

        if parts[:2] == ["v1", "machines"] and len(parts) == 2:
            return 200, json.dumps([self.machine()]).encode()

        if parts[:2] == ["v1", "machines"] and len(parts) >= 3:
            mid, rest = parts[2], parts[3:]
            if mid != MACHINE_ID:
                return 404, json.dumps(
                    {"error": {"code": "not_found", "message": "no machine"}}
                ).encode()
            if rest == []:
                self.tick()
                return 200, json.dumps(self.machine()).encode()
            if rest == ["wake"]:
                if self.wake_conflict:
                    return 409, json.dumps({"error": {
                        "code": "operation_conflict",
                        "message": "another operation is in progress",
                        "operationId": "op-busy"}}).encode()
                self.wake_count += 1
                if self.state in ("suspended", "paused"):
                    self.state = "running"
                return 200, json.dumps(self.machine()).encode()
            if rest == ["start"]:
                if "Idempotency-Key" not in headers:
                    return 400, json.dumps({"error": {
                        "code": "bad_request",
                        "message": "missing Idempotency-Key"}}).encode()
                if self.start_conflict:
                    return 409, json.dumps({"error": {
                        "code": "operation_conflict",
                        "message": "start already in progress",
                        "operationId": "op-busy"}}).encode()
                if self.state == "running":
                    return 409, json.dumps({"error": {
                        "code": "operation_conflict",
                        "message": "the sandbox is running"}}).encode()
                self.start_count += 1
                self.ticks = 0
                self.state = "starting"
                op_id = f"op-{self.start_count}"
                self.operations[op_id] = {
                    "id": op_id, "machineId": MACHINE_ID, "type": "start",
                    "state": "queued", "phase": "scheduling",
                    "error": None,
                    "createdAt": "2026-12-31T00:00:00Z",
                    "updatedAt": "2026-12-31T00:00:00Z",
                }
                if self.mode == "hang":
                    self.operations[op_id]["state"] = "running"
                return 202, json.dumps(self.operations[op_id]).encode()
            if rest == ["exec"]:
                self.execs.append(str((self.requests[-1].get("body") or {}).get("cmd", "")))
                if not self.exec_ok:
                    return 200, json.dumps({
                        "stdout": "", "stderr": "session unavailable",
                        "exitCode": 1, "timedOut": False,
                    }).encode()
                return 200, json.dumps({
                    "stdout": f"BLACKHEART_READY {self.host} {self.kernel}\n",
                    "stderr": "", "exitCode": 0, "durationMs": 12,
                }).encode()
            if rest and rest[0] == "files":
                if method == "PUT":
                    q = urllib.parse.parse_qs(parsed.query)
                    target = (q.get("path") or ["/tmp/x"])[0]
                    self.files[target] = body or b""
                    return 201, json.dumps({
                        "path": target, "size": len(body or b""),
                        "sha256": "0" * 64,
                    }).encode()
                return 200, json.dumps({"files": []}).encode()

        if parts[:2] == ["v1", "operations"]:
            op = self.operations.get(parts[2])
            if op is None:
                return 404, json.dumps({"error": {"code": "not_found",
                                                  "message": "no operation"}}).encode()
            self.tick()
            return 200, json.dumps(op).encode()

        return 404, json.dumps({"error": {"code": "not_found", "message": path}}).encode()


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #

@pytest.fixture(autouse=True)
def _clear_cache():
    L.reset_ready_cache()
    yield
    L.reset_ready_cache()


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


def client_for(fake: FakeJonathan) -> InstaBoxClient:
    return InstaBoxClient("https://fake.instabox.sh", "ibk_test", transport=fake.transport)


def barrier(fake, tmp_path, clock, **kwargs):
    """Call the barrier with a fast, deterministic clock."""
    kwargs.setdefault("directory", tmp_path)
    kwargs.setdefault("sleep", clock.sleep)
    kwargs.setdefault("clock", clock.clock)
    kwargs.setdefault("rng", lambda: 0.5)
    kwargs.setdefault("selector", MACHINE_NAME)
    kwargs.setdefault("task_id", "task-1")
    return L.ensure_execution_environment_ready(
        client=client_for(fake), **kwargs
    )


# --------------------------------------------------------------------------- #
# 1-5: the states a machine arrives in
# --------------------------------------------------------------------------- #

def test_1_an_already_running_machine_is_reused(tmp_path, clock):
    fake = FakeJonathan(state="running")
    identity = barrier(fake, tmp_path, clock)

    assert identity.state == "running"
    assert identity.via == "reused" and identity.started is False
    assert fake.start_count == 0 and fake.wake_count == 0
    # Reuse is still proved by a real remote command, not by the reported state.
    assert fake.execs and L.HEALTH_MARKER in fake.execs[0]
    assert identity.host == "instabox-jonathan"


def test_2_a_suspended_machine_is_woken_and_never_started(tmp_path, clock):
    fake = FakeJonathan(state="suspended")
    ledger = L.EventLedger()
    identity = barrier(fake, tmp_path, clock, ledger=ledger)

    assert fake.wake_count == 1
    assert fake.start_count == 0, "a suspended machine is resumed, not started"
    assert identity.state == "running" and identity.started is True
    requested = [e for e in ledger.events() if e.name == L.MACHINE_START_REQUESTED]
    assert requested and "wake" in requested[0].detail


def test_3_a_paused_machine_is_woken_not_started(tmp_path, clock):
    # The API calls a pause `suspended`; older answers and the CLI say `paused`.
    fake = FakeJonathan(state="paused")
    identity = barrier(fake, tmp_path, clock)

    assert fake.wake_count == 1
    assert fake.start_count == 0
    assert identity.host


def test_4_a_stopped_machine_is_started_and_the_operation_is_polled(tmp_path, clock):
    fake = FakeJonathan(state="stopped", ticks_to_run=2)
    identity = barrier(fake, tmp_path, clock)

    assert fake.start_count == 1
    starts = fake.posts("/start")
    assert starts and starts[0]["headers"].get("Idempotency-Key"), \
        "the API requires an Idempotency-Key on start"
    assert [p["path"] for p in fake.requests if "/operations/" in p["path"]], \
        "the start operation was not polled"
    assert identity.state == "running" and identity.started is True


def test_5_startup_succeeds_and_emits_the_documented_events(tmp_path, clock):
    fake = FakeJonathan(state="stopped")
    ledger = L.EventLedger(tmp_path / "events.jsonl")
    identity = barrier(fake, tmp_path, clock, ledger=ledger)

    names = [e.name for e in ledger.events()]
    for expected in (
        L.MACHINE_DISCOVERED,
        L.MACHINE_STATE_CHECKED,
        L.MACHINE_START_REQUESTED,
        L.MACHINE_STARTING,
        L.MACHINE_READY,
        L.TASK_RELEASED_AFTER_MACHINE_READY,
    ):
        assert expected in names, f"{expected} missing from {names}"
    ready = [e for e in ledger.events() if e.name == L.MACHINE_READY][0]
    assert ready.machine_id == MACHINE_ID and ready.detail.startswith("host=")
    assert identity.machine_id == MACHINE_ID
    # The ledger is on disk, one JSON object per line, and carries no credential.
    lines = (tmp_path / "events.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert lines and all(json.loads(line)["event"] for line in lines)
    assert "ibk_test" not in (tmp_path / "events.jsonl").read_text(encoding="utf-8")


# --------------------------------------------------------------------------- #
# 6-9: the ways startup fails
# --------------------------------------------------------------------------- #

def test_6_startup_timeout_blocks_the_task_with_its_reason(tmp_path, clock):
    fake = FakeJonathan(state="stopped", mode="hang")
    ledger = L.EventLedger()
    config = L.LifecycleConfig(deadline_s=5.0)

    with pytest.raises(L.ReadinessTimeout) as excinfo:
        barrier(fake, tmp_path, clock, ledger=ledger, config=config)

    assert excinfo.value.classification == L.TIMEOUT
    assert L.MACHINE_START_FAILED in [e.name for e in ledger.events()]
    assert L.TASK_BLOCKED_MACHINE_UNAVAILABLE in [e.name for e in ledger.events()]
    blocked = [e for e in ledger.events() if e.name == L.TASK_BLOCKED_MACHINE_UNAVAILABLE][0]
    assert blocked.classification == L.TIMEOUT
    # The wait was bounded: the fake clock advanced past the deadline and stopped.
    assert clock.slept >= 5.0
    assert fake.execs == [], "a machine that never ran was never probed"


def test_7_an_authentication_failure_is_its_own_classification(tmp_path, clock):
    fake = FakeJonathan(state="running", auth_status=401)
    ledger = L.EventLedger()

    with pytest.raises(L.MachineUnavailable) as excinfo:
        barrier(fake, tmp_path, clock, ledger=ledger)

    assert excinfo.value.classification == L.AUTH
    assert excinfo.value.retryable is False
    assert L.TASK_BLOCKED_MACHINE_UNAVAILABLE in [e.name for e in ledger.events()]


def test_8_a_network_interruption_is_classified_and_retryable(tmp_path, clock):
    fake = FakeJonathan(state="running", network=True)

    with pytest.raises(L.MachineUnavailable) as excinfo:
        barrier(fake, tmp_path, clock)

    assert excinfo.value.classification == L.NETWORK
    assert excinfo.value.retryable is True


def test_9_a_running_machine_that_cannot_execute_is_not_ready(tmp_path, clock):
    fake = FakeJonathan(state="running", exec_ok=False)
    ledger = L.EventLedger()

    with pytest.raises(L.MachineUnavailable) as excinfo:
        barrier(fake, tmp_path, clock, ledger=ledger)

    assert excinfo.value.classification == L.HEALTH
    assert L.MACHINE_HEALTH_CHECK_FAILED in [e.name for e in ledger.events()]
    assert L.MACHINE_READY not in [e.name for e in ledger.events()]
    assert L.TASK_BLOCKED_MACHINE_UNAVAILABLE in [e.name for e in ledger.events()]


# --------------------------------------------------------------------------- #
# 10-12: concurrency, interruption, recovery
# --------------------------------------------------------------------------- #

def test_10_ten_tasks_share_one_startup(tmp_path):
    fake = FakeJonathan(state="stopped", ticks_to_run=2)
    clock = FakeClock()
    results: list[L.MachineIdentity] = []
    errors: list[Exception] = []
    start_gate = threading.Barrier(10)

    def task(n: int) -> None:
        try:
            start_gate.wait(timeout=10)
            results.append(barrier(fake, tmp_path, clock, task_id=f"task-{n}"))
        except Exception as exc:  # noqa: BLE001 - collected and asserted below
            errors.append(exc)

    threads = [threading.Thread(target=task, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)

    assert not errors, errors
    assert len(results) == 10
    assert fake.start_count == 1, "ten tasks must share one startup"
    assert fake.wake_count == 0
    assert {r.machine_id for r in results} == {MACHINE_ID}
    assert all(r.host == "instabox-jonathan" for r in results)


def test_11_a_restart_during_startup_attaches_to_the_operation(tmp_path, clock):
    # A worker died mid-start: the machine is `starting` and an operation exists.
    fake = FakeJonathan(state="starting", ticks_to_run=2)
    fake.operations["op-1"] = {
        "id": "op-1", "machineId": MACHINE_ID, "type": "start",
        "state": "running", "phase": "booting", "error": None,
    }
    # A *fresh* manager (as a restarted process is) must not start it again.
    lifecycle = L.MachineLifecycle(
        client_for(fake), MACHINE_NAME,
        ledger=L.EventLedger(), sleep=clock.sleep, clock=clock.clock, rng=lambda: 0.5,
    )
    identity = lifecycle.ensure(task_id="restarted")

    assert fake.start_count == 0, "a second start was issued after a crash"
    assert identity.state == "running"
    starting = [e for e in lifecycle.ledger.events() if e.name == L.MACHINE_STARTING]
    assert any("already in flight" in e.detail for e in starting)


def test_12_a_task_succeeds_after_the_machine_recovers(tmp_path):
    fake = FakeJonathan(state="stopped", network=True)
    clock = FakeClock()
    with pytest.raises(L.MachineUnavailable):
        barrier(fake, tmp_path, clock)

    fake.network = False
    identity = barrier(fake, tmp_path, clock, task_id="retry")
    assert identity.host == "instabox-jonathan"
    assert fake.start_count == 1


# --------------------------------------------------------------------------- #
# 13-15: nothing may bypass the barrier, and nothing falls back to local
# --------------------------------------------------------------------------- #

class _Job:
    def __init__(self, job_id: str, payload: dict) -> None:
        self.id = job_id
        self.payload = payload


def test_13_the_scheduler_cannot_bypass_the_barrier(monkeypatch):
    from blackheart.scheduler import executors as ex

    ran: list[str] = []
    monkeypatch.setitem(
        ex.EXECUTORS, "hunt",
        lambda job, ctx: ran.append(job.id) or ex.ExecOutcome(ok=True, summary="ran"),
    )

    def blocked(**kwargs):
        raise L.MachineUnavailable("machine is down", classification=L.TIMEOUT)

    monkeypatch.setattr(L, "ensure_execution_environment_ready", blocked)
    executor = ex.get_executor("hunt")
    outcome = executor(_Job("job-1", {"cloud": True, "machine": MACHINE_NAME}),
                       ex.ExecContext(authorize=lambda *a: None))

    assert ran == [], "the engine ran without the barrier"
    assert outcome.ok is False and outcome.retryable is True
    assert outcome.result["machine_unavailable"]["classification"] == L.TIMEOUT
    assert "blocked" in outcome.summary


def test_13b_a_local_job_is_not_gated(monkeypatch):
    from blackheart.scheduler import executors as ex

    monkeypatch.delenv(L.ENV_REQUIRE, raising=False)
    ran: list[str] = []
    monkeypatch.setitem(
        ex.EXECUTORS, "hunt",
        lambda job, ctx: ran.append(job.id) or ex.ExecOutcome(ok=True),
    )
    outcome = ex.get_executor("hunt")(
        _Job("local-1", {"asset": "a"}), ex.ExecContext(authorize=lambda *a: None)
    )
    assert outcome.ok and ran == ["local-1"]


def test_14_background_agents_cannot_bypass_the_barrier(tmp_path, clock):
    fake = FakeJonathan(state="stopped", mode="hang")
    fake_client = client_for(fake)
    config = L.LifecycleConfig(deadline_s=5.0)

    with pytest.raises(L.MachineUnavailable):
        CloudRunner.open(
            fake_client, new_engagement_id(), workdir_root=tmp_path,
            selector=MACHINE_NAME, config=config, directory=tmp_path,
            sleep=clock.sleep, clock=clock.clock, rng=lambda: 0.5,
        )
    # No engagement, no directory, no workload: the agent never began.
    assert not (tmp_path / "engagements").exists()
    assert fake.execs == []


def test_15_there_is_no_local_fallback(tmp_path, clock):
    fake = FakeJonathan(state="stopped", network=True)
    fake_client = client_for(fake)

    with pytest.raises(L.MachineUnavailable):
        CloudRunner.open(fake_client, "eng-x", workdir_root=tmp_path,
                         selector=MACHINE_NAME, directory=tmp_path,
                         sleep=clock.sleep, clock=clock.clock, rng=lambda: 0.5)

    # The remote client is the only executor in the package: no subprocess, no
    # local shell, nowhere to fall back to.
    source = Path(L.__file__).read_text(encoding="utf-8")
    assert "subprocess" not in source and "os.system" not in source


def test_15b_a_missing_credential_blocks_rather_than_running_locally(monkeypatch, tmp_path):
    monkeypatch.delenv("INSTABOX_API_KEY", raising=False)
    monkeypatch.setenv(L.ENV_STATE_DIR, str(tmp_path))
    with pytest.raises(L.MachineUnavailable) as excinfo:
        L.ensure_execution_environment_ready(selector=MACHINE_NAME, directory=tmp_path)
    assert excinfo.value.classification == L.AUTH
    assert "never falls back to local execution" in str(excinfo.value)


# --------------------------------------------------------------------------- #
# 16-17: no duplicate machine, engagement isolation intact
# --------------------------------------------------------------------------- #

def test_16_a_startup_never_creates_a_machine(tmp_path, clock):
    fake = FakeJonathan(state="stopped")
    barrier(fake, tmp_path, clock)

    client = client_for(fake)
    for forbidden in ("create_machine", "delete_machine", "resize", "suspend", "restore"):
        assert not hasattr(client, forbidden), f"the client exposes {forbidden}"
    # The only machine-level POSTs are the two documented lifecycle calls.
    posts = [r["path"] for r in fake.requests if r["method"] == "POST"]
    assert set(posts) <= {
        f"/v1/machines/{MACHINE_ID}/start",
        f"/v1/machines/{MACHINE_ID}/wake",
        f"/v1/machines/{MACHINE_ID}/exec",
    }, posts
    assert fake.start_count == 1


def test_17_engagement_isolation_survives_the_barrier(tmp_path, clock):
    fake = FakeJonathan(state="stopped")
    fake_client = client_for(fake)
    kwargs = dict(workdir_root=tmp_path, selector=MACHINE_NAME, directory=tmp_path,
                  sleep=clock.sleep, clock=clock.clock, rng=lambda: 0.5)

    one = CloudRunner.open(fake_client, "eng-one", **kwargs)
    two = CloudRunner.open(fake_client, "eng-two", **kwargs)
    one.execute("echo one")
    two.execute("echo two")

    assert one.remote_dir != two.remote_dir
    assert one.local_dir != two.local_dir
    assert one.audit_path != two.audit_path
    one_audit = [json.loads(l) for l in one.audit_path.read_text().splitlines()]
    two_audit = [json.loads(l) for l in two.audit_path.read_text().splitlines()]
    assert {r["engagement"] for r in one_audit} == {"eng-one"}
    assert {r["engagement"] for r in two_audit} == {"eng-two"}
    # The second engagement reused the machine the first one started.
    assert fake.start_count == 1


# --------------------------------------------------------------------------- #
# The choke points: the CLI, and readiness observability
# --------------------------------------------------------------------------- #

def test_the_cli_execute_runs_the_barrier_first(monkeypatch, tmp_path, clock):
    from blackheart import cli

    fake = FakeJonathan(state="stopped")
    fake_client = client_for(fake)
    cfg = CloudConfig(server="https://fake.instabox.sh", api_key="ibk_test",
                      machine=MACHINE_NAME, workdir_root=tmp_path)
    monkeypatch.setattr(cli, "_cloud_config", lambda args: cfg)
    monkeypatch.setattr(cli, "_cloud_client", lambda cfg: (fake_client, 0))
    monkeypatch.setenv(L.ENV_STATE_DIR, str(tmp_path))

    import argparse

    args = argparse.Namespace(command=["echo hi"], engagement="eng-cli", timeout=30,
                              artifact=None, artifact_name=None, json=False)
    rc = cli.cmd_cloud_execute(args)

    assert rc == 0
    assert fake.start_count == 1
    # The first remote command is the health probe, before the engagement exists.
    assert L.HEALTH_MARKER in fake.execs[0]
    assert any("echo hi" in e for e in fake.execs[1:])


def test_the_cli_blocks_a_task_when_the_machine_never_starts(monkeypatch, tmp_path, clock):
    from blackheart import cli

    fake = FakeJonathan(state="stopped", mode="hang")
    fake_client = client_for(fake)
    cfg = CloudConfig(server="https://fake.instabox.sh", api_key="ibk_test",
                      machine=MACHINE_NAME, workdir_root=tmp_path)
    monkeypatch.setattr(cli, "_cloud_config", lambda args: cfg)
    monkeypatch.setattr(cli, "_cloud_client", lambda cfg: (fake_client, 0))
    monkeypatch.setenv(L.ENV_STATE_DIR, str(tmp_path))
    monkeypatch.setenv(L.ENV_DEADLINE, "3")

    import argparse

    args = argparse.Namespace(command=["echo hi"], engagement="eng-cli", timeout=30,
                              artifact=None, artifact_name=None, json=False)
    rc = cli.cmd_cloud_execute(args)

    assert rc == cli.EXIT_CLOUD_MACHINE_UNAVAILABLE
    assert not any("echo hi" in e for e in fake.execs), "the workload ran anyway"


def test_readiness_is_exposed_for_status(tmp_path, clock):
    fake = FakeJonathan(state="running")
    barrier(fake, tmp_path, clock)

    report = L.readiness_report(
        client=client_for(fake), selector=MACHINE_NAME, directory=tmp_path
    )
    assert report["record"]["machine_id"] == MACHINE_ID
    assert report["verified_recently"] is True
    assert report["machines"][0]["name"] == MACHINE_NAME


def test_the_idempotency_key_is_ascii_and_sized_for_the_api():
    key = new_idempotency_key()
    assert 1 <= len(key) <= 200
    assert key.isascii() and " " not in key
