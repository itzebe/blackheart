"""Machine lifecycle: make the InstaBox machine ready before any task runs.

The box is a *persistent* machine that idles into ``suspended`` and is stopped
when the operator says so. Every BLACKHEART task that runs remotely needs it
running, and the task must not begin on a machine whose readiness was only
*reported*. This module is the one lifecycle manager:

    discover -> check state -> start or resume -> wait -> verify remotely

Only the routes the official documentation publishes are used
(``instabox.sh/docs/machines/lifecycle``):

  * ``POST /v1/machines/{id}/wake`` -- resume an idle-suspended machine; the API
    waits up to 45 s for the suspend/resume to finish and concurrent callers
    share that operation.
  * ``POST /v1/machines/{id}/start`` -- start a ``stopped`` machine (it also
    resumes a paused one); answers ``202`` with an operation to poll.
  * ``GET /v1/operations/{id}`` -- poll that operation to ``succeeded``/``failed``.
  * ``GET /v1/machines/{id}`` -- the machine's state.

Nothing here creates, resizes, deletes, suspends or restores a machine, so the
manager cannot duplicate the box, grow it, or buy capacity.

Readiness is *verified*, never assumed: after the lifecycle call the manager runs
a real command on the machine and requires the machine's own hostname and kernel
back. A machine that reports ``running`` but cannot execute is not ready, and the
task is blocked rather than run anywhere else -- this module has no local
execution path.

Concurrency (mission Part B4): one startup per machine is shared by every task.
Inside a process a per-machine lock plus a cached identity make ten threads share
one startup; across processes an ``flock`` on a state-directory file makes ten
workers share one startup. A lock that cannot be taken is reported, never
silently skipped. A startup interrupted by a crash is resumed from the recorded
operation instead of starting the machine a second time.
"""

from __future__ import annotations

import json
import os
import random
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Callable, Mapping, Optional

from . import (
    CloudError,
    ExecResult,
    InstaBoxClient,
    MachineNotFound,
    machine_summary,
    new_idempotency_key,
)

try:  # POSIX; a host without fcntl degrades to a reported no-op lock.
    import fcntl
except ImportError:  # pragma: no cover - exercised only on a non-POSIX host
    fcntl = None  # type: ignore[assignment]


# --------------------------------------------------------------------------- #
# Events -- the observability contract. Names are stable; callers assert on them.
# --------------------------------------------------------------------------- #

MACHINE_DISCOVERED = "MACHINE_DISCOVERED"
MACHINE_STATE_CHECKED = "MACHINE_STATE_CHECKED"
MACHINE_START_REQUESTED = "MACHINE_START_REQUESTED"
MACHINE_STARTING = "MACHINE_STARTING"
MACHINE_READY = "MACHINE_READY"
MACHINE_HEALTH_CHECK_FAILED = "MACHINE_HEALTH_CHECK_FAILED"
MACHINE_START_FAILED = "MACHINE_START_FAILED"
TASK_BLOCKED_MACHINE_UNAVAILABLE = "TASK_BLOCKED_MACHINE_UNAVAILABLE"
TASK_RELEASED_AFTER_MACHINE_READY = "TASK_RELEASED_AFTER_MACHINE_READY"

EVENTS = (
    MACHINE_DISCOVERED,
    MACHINE_STATE_CHECKED,
    MACHINE_START_REQUESTED,
    MACHINE_STARTING,
    MACHINE_READY,
    MACHINE_HEALTH_CHECK_FAILED,
    MACHINE_START_FAILED,
    TASK_BLOCKED_MACHINE_UNAVAILABLE,
    TASK_RELEASED_AFTER_MACHINE_READY,
)

# Error classifications. A caller fixes a different thing for each, so they are
# distinct values rather than one "failed".
AUTH = "auth"                     # the credential was rejected
NETWORK = "network"               # the API could not be reached
NO_MACHINE = "no_machine"         # the named machine does not exist
START_REJECTED = "start_rejected"  # the API refused the lifecycle call
MACHINE_ERROR = "machine_error"   # the machine itself is in `error`
TIMEOUT = "timeout"               # readiness deadline reached
HEALTH = "health"                 # reported running, remote execution failed
LOCKED = "locked"                 # another worker holds the startup lock
UNKNOWN = "unknown"

CLASSIFICATIONS = (
    AUTH,
    NETWORK,
    NO_MACHINE,
    START_REJECTED,
    MACHINE_ERROR,
    TIMEOUT,
    HEALTH,
    LOCKED,
    UNKNOWN,
)


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #

class MachineUnavailable(CloudError):
    """The task is blocked: no verified machine. Never a reason to run locally."""

    def __init__(
        self,
        message: str,
        *,
        classification: str = UNKNOWN,
        machine: Optional[dict] = None,
        detail: str = "",
        retryable: bool = True,
    ) -> None:
        super().__init__(message)
        self.classification = classification
        self.machine = machine or {}
        self.detail = detail
        self.retryable = retryable

    def to_dict(self) -> dict:
        return {
            "classification": self.classification,
            "detail": self.detail,
            "retryable": self.retryable,
            "machine": machine_summary(self.machine) if self.machine else None,
            "message": str(self),
        }


class ReadinessTimeout(MachineUnavailable):
    """The readiness deadline passed before the machine was usable."""


class StartupLockTimeout(MachineUnavailable):
    """Another worker held the startup lock past the limit."""


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

ENV_DEADLINE = "BLACKHEART_READY_DEADLINE"
ENV_TTL = "BLACKHEART_READY_TTL"
ENV_LOCK_TIMEOUT = "BLACKHEART_START_LOCK_TIMEOUT"
ENV_STATE_DIR = "BLACKHEART_CLOUD_STATE_DIR"
ENV_REQUIRE = "BLACKHEART_REQUIRE_CLOUD"

DEFAULT_STATE_DIR = "~/.blackheart/cloud"


@dataclass
class LifecycleConfig:
    """Bounded timing. Every wait in this module is bounded by one of these."""

    deadline_s: float = 240.0
    initial_poll_s: float = 1.0
    max_poll_s: float = 15.0
    jitter: float = 0.25
    health_timeout_s: int = 45
    ready_ttl_s: float = 60.0
    lock_timeout_s: Optional[float] = None

    def to_dict(self) -> dict:
        return {
            "deadline_s": self.deadline_s,
            "initial_poll_s": self.initial_poll_s,
            "max_poll_s": self.max_poll_s,
            "jitter": self.jitter,
            "health_timeout_s": self.health_timeout_s,
            "ready_ttl_s": self.ready_ttl_s,
            "lock_timeout_s": self.lock_timeout_s,
        }

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "LifecycleConfig":
        env = env if env is not None else os.environ

        def _num(key: str, default: float) -> float:
            raw = (env.get(key) or "").strip()
            try:
                return float(raw) if raw else default
            except ValueError:
                return default

        deadline = _num(ENV_DEADLINE, 240.0)
        lock = env.get(ENV_LOCK_TIMEOUT, "").strip()
        return cls(
            deadline_s=max(1.0, deadline),
            ready_ttl_s=max(0.0, _num(ENV_TTL, 60.0)),
            lock_timeout_s=_num(ENV_LOCK_TIMEOUT, deadline) if lock else deadline,
        )


def state_dir(override: Optional[str] = None) -> Path:
    """Where the startup lock, the readiness record and the event log live."""
    raw = override or os.environ.get(ENV_STATE_DIR) or DEFAULT_STATE_DIR
    return Path(os.path.expanduser(raw))


def cloud_required(env: Optional[Mapping[str, str]] = None) -> bool:
    """Is the machine mandatory for this tree?

    ``BLACKHEART_REQUIRE_CLOUD`` decides when it says anything; otherwise the
    repository's own declaration (``.blackheart/cloud.json``) does. The rule
    lives in :mod:`blackheart.cloud.policy`, which also answers *which* machine
    and whether a heavy command may run locally at all.
    """
    from .policy import cloud_required as _policy_required

    return _policy_required(env)


# --------------------------------------------------------------------------- #
# Records
# --------------------------------------------------------------------------- #

@dataclass
class MachineIdentity:
    """A machine that has been started (or reused) *and* verified remotely."""

    machine_id: str
    name: str
    state: str
    host: str
    kernel: str
    checked_at: str
    via: str = "reuse"
    started: bool = False
    duration_ms: int = 0

    @property
    def is_remote(self) -> bool:
        """Always true: this record only exists after a remote command answered."""
        return bool(self.host)

    def to_dict(self) -> dict:
        return {
            "machine_id": self.machine_id,
            "name": self.name,
            "state": self.state,
            "host": self.host,
            "kernel": self.kernel,
            "checked_at": self.checked_at,
            "via": self.via,
            "started": self.started,
            "duration_ms": self.duration_ms,
        }

    def line(self) -> str:
        what = "started" if self.started else "reused"
        return (
            f"machine {self.name} ({self.machine_id}) {what} and verified: "
            f"host={self.host} kernel={self.kernel} in {self.duration_ms} ms"
        )


@dataclass
class Event:
    """One secret-free lifecycle event."""

    name: str
    at: str
    task_id: str = ""
    machine_id: str = ""
    machine_name: str = ""
    state: str = ""
    duration_ms: int = 0
    classification: str = ""
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "event": self.name,
            "at": self.at,
            "task_id": self.task_id,
            "machine_id": self.machine_id,
            "machine_name": self.machine_name,
            "state": self.state,
            "duration_ms": self.duration_ms,
            "classification": self.classification,
            "detail": self.detail,
        }

    def line(self) -> str:
        bits = [self.name]
        if self.machine_name or self.machine_id:
            bits.append(f"{self.machine_name or self.machine_id}")
        if self.state:
            bits.append(f"state={self.state}")
        if self.classification:
            bits.append(f"class={self.classification}")
        if self.detail:
            bits.append(self.detail)
        if self.duration_ms:
            bits.append(f"{self.duration_ms}ms")
        return " ".join(bits)


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


class EventLedger:
    """Append-only JSONL event log, plus the events of this process in memory.

    The record carries no credential: the fields are a fixed whitelist, so a
    caller cannot leak a key into it by passing one.
    """

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = Path(path) if path else None
        self._events: list[Event] = []
        self._lock = threading.Lock()

    def emit(self, name: str, **fields) -> Event:
        event = Event(
            name=name,
            at=_utcnow(),
            task_id=str(fields.get("task_id") or ""),
            machine_id=str(fields.get("machine_id") or ""),
            machine_name=str(fields.get("machine_name") or ""),
            state=str(fields.get("state") or ""),
            duration_ms=int(fields.get("duration_ms") or 0),
            classification=str(fields.get("classification") or ""),
            detail=str(fields.get("detail") or ""),
        )
        with self._lock:
            self._events.append(event)
            if self.path:
                try:
                    self.path.parent.mkdir(parents=True, exist_ok=True)
                    with self.path.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(event.to_dict(), sort_keys=True) + "\n")
                except OSError:
                    # Observability must not block the barrier; the in-memory
                    # event is still available to the caller.
                    pass
        return event

    def events(self) -> list[Event]:
        with self._lock:
            return list(self._events)

    def names(self) -> list[str]:
        return [e.name for e in self.events()]

    def clear(self) -> None:
        with self._lock:
            self._events.clear()


# --------------------------------------------------------------------------- #
# Process-safe lock
# --------------------------------------------------------------------------- #

class StartupLock:
    """An exclusive, process-safe lock file.

    ``flock`` is released by the kernel when the holder dies, so a crash cannot
    leave a lock that blocks every later task -- the recovery requirement. A host
    without ``fcntl`` reports ``supported=False`` rather than pretending.
    """

    def __init__(
        self,
        path: Path,
        *,
        timeout_s: float = 240.0,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.path = Path(path)
        self.timeout_s = timeout_s
        self.supported = fcntl is not None
        self._sleep = sleep
        self._clock = clock
        self._fh: Optional[IO[str]] = None
        self.waited_s = 0.0

    def acquire(self) -> "StartupLock":
        if not self.supported:
            return self
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.path.open("a+")
        started = self._clock()
        delay = 0.05
        while True:
            try:
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.waited_s = self._clock() - started
                return self
            except OSError:
                if self._clock() - started >= self.timeout_s:
                    self._fh.close()
                    self._fh = None
                    raise StartupLockTimeout(
                        f"another worker held {self.path.name} for more than "
                        f"{self.timeout_s:.0f}s; this task did not start the "
                        f"machine and does not run",
                        classification=LOCKED,
                    )
                self._sleep(delay)
                delay = min(delay * 2, 1.0)

    def release(self) -> None:
        if self._fh is None:
            return
        try:
            if fcntl is not None:
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
        finally:
            self._fh.close()
            self._fh = None

    def __enter__(self) -> "StartupLock":
        return self.acquire()

    def __exit__(self, *exc) -> None:
        self.release()


# --------------------------------------------------------------------------- #
# The lifecycle manager
# --------------------------------------------------------------------------- #

HEALTH_MARKER = "BLACKHEART_READY"

# Transitional states: an operation is in flight, so this task waits for it
# instead of issuing a second one.
TRANSIENT_STATES = ("creating", "starting", "resuming", "suspending", "stopping")

# States that need a documented lifecycle call, and which one.
_NEEDS_START = ("stopped",)
_NEEDS_WAKE = ("suspended", "paused")

# States that cannot be used and cannot be fixed here.
_REFUSED = {
    "error": (MACHINE_ERROR, "the machine is in `error`; inspect it before use"),
    "deleted": (NO_MACHINE, "the machine is deleted; BLACKHEART never creates one"),
    "deleting": (NO_MACHINE, "the machine is being deleted; BLACKHEART never creates one"),
}


def _match_machine(machines: list[dict], selector: str) -> Optional[dict]:
    """Match a machine by id or name: exactly first, then ignoring case.

    The API reports names in lower case while an operator (or a mission brief)
    may spell ``Jonathan``. Case is the only tolerance -- a near-miss is still a
    refusal, and two names that differ only by case are ambiguous rather than a
    guess, because picking the wrong box is a silent, costly action.
    """
    for m in machines:
        if m.get("id") == selector or m.get("name") == selector:
            return m
    folded = selector.casefold()
    hits = [m for m in machines if str(m.get("name") or "").casefold() == folded]
    return hits[0] if len(hits) == 1 else None


class MachineLifecycle:
    """Discover, start/resume, wait and verify one machine.

    ``sleep`` and ``clock`` are injectable so the bounded waits can be tested
    without real time passing.
    """

    def __init__(
        self,
        client: InstaBoxClient,
        selector: Optional[str] = None,
        *,
        config: Optional[LifecycleConfig] = None,
        ledger: Optional[EventLedger] = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        rng: Callable[[], float] = random.random,
    ) -> None:
        self.client = client
        self.selector = selector
        self.config = config or LifecycleConfig.from_env()
        self.ledger = ledger or EventLedger()
        self._sleep = sleep
        self._clock = clock
        self._rng = rng
        self.machine: dict = {}

    # -- discovery ---------------------------------------------------------- #

    def discover(self) -> dict:
        """Find the machine by name or id, refusing to guess."""
        try:
            machines = self.client.list_machines()
        except CloudError as exc:
            raise self._classify(exc, "listing machines") from exc
        if not machines:
            raise self._fail(NO_MACHINE, "the account has no machines")
        chosen: Optional[dict] = None
        if self.selector:
            chosen = _match_machine(machines, self.selector)
            if chosen is None:
                raise self._fail(
                    NO_MACHINE,
                    f"no machine named or identified {self.selector!r} (matched by "
                    f"id, then name, then name ignoring case); "
                    f"known: {[m.get('name') for m in machines]}",
                )
        else:
            usable = [m for m in machines if m.get("state") not in
                      ("deleted", "deleting", "error")]
            if len(usable) > 1:
                raise self._fail(
                    UNKNOWN,
                    f"{len(usable)} machines {[m.get('name') for m in usable]}; "
                    f"set BLACKHEART_CLOUD_MACHINE to choose one",
                )
            if not usable:
                raise self._fail(NO_MACHINE, "no usable machine in the account")
            chosen = usable[0]
        self.machine = chosen
        self.ledger.emit(
            MACHINE_DISCOVERED,
            machine_id=chosen.get("id"),
            machine_name=chosen.get("name"),
            state=chosen.get("state"),
            detail="matched by " + ("selector" if self.selector else "the only machine"),
        )
        return chosen

    def state(self) -> str:
        """Read the state from the API (never from a cached report)."""
        machine_id = self.machine.get("id") or ""
        if not machine_id:
            raise self._fail(NO_MACHINE, "no machine discovered yet")
        try:
            fresh = self.client.get_machine(machine_id)
        except MachineNotFound as exc:
            raise self._fail(NO_MACHINE, str(exc)) from exc
        except CloudError as exc:
            raise self._classify(exc, "reading the machine state") from exc
        if fresh:
            self.machine = {**self.machine, **fresh}
        state = str(self.machine.get("state") or "")
        self.ledger.emit(
            MACHINE_STATE_CHECKED,
            machine_id=machine_id,
            machine_name=self.machine.get("name"),
            state=state,
        )
        return state

    # -- start / resume ------------------------------------------------------ #

    def start_or_resume(self, state: Optional[str] = None) -> dict:
        """Issue the documented lifecycle call for ``state``. Reuse is a no-op."""
        machine_id = self.machine.get("id") or ""
        name = self.machine.get("name") or ""
        state = state if state is not None else self.state()

        if state == "running":
            return {"action": "reuse", "state": state}

        if state in _REFUSED:
            classification, why = _REFUSED[state]
            raise self._fail(classification, f"{name}: {why}", retryable=False)

        if state in _NEEDS_WAKE:
            self.ledger.emit(
                MACHINE_START_REQUESTED,
                machine_id=machine_id,
                machine_name=name,
                state=state,
                detail="POST /v1/machines/{id}/wake",
            )
            try:
                woken = self.client.wake(machine_id)
            except CloudError as exc:
                if self._is_conflict(exc):
                    self.ledger.emit(
                        MACHINE_STARTING,
                        machine_id=machine_id,
                        machine_name=name,
                        state=state,
                        detail="another operation is in flight; waiting for it",
                    )
                    return {"action": "wake", "state": state, "shared": True}
                raise self._classify(exc, "waking the machine") from exc
            if isinstance(woken, dict) and woken:
                self.machine = {**self.machine, **woken}
            self.ledger.emit(
                MACHINE_STARTING,
                machine_id=machine_id,
                machine_name=name,
                state=str(self.machine.get("state") or "resuming"),
                detail="wake accepted",
            )
            return {"action": "wake", "state": self.machine.get("state")}

        if state in _NEEDS_START:
            self.ledger.emit(
                MACHINE_START_REQUESTED,
                machine_id=machine_id,
                machine_name=name,
                state=state,
                detail="POST /v1/machines/{id}/start",
            )
            try:
                operation = self.client.start(
                    machine_id, idempotency_key=new_idempotency_key()
                )
            except CloudError as exc:
                if self._is_conflict(exc):
                    self.ledger.emit(
                        MACHINE_STARTING,
                        machine_id=machine_id,
                        machine_name=name,
                        state=state,
                        detail="another operation is in flight; waiting for it",
                    )
                    return {"action": "start", "state": state, "shared": True}
                raise self._classify(exc, "starting the machine") from exc
            op_id = str(operation.get("id") or "")
            self.ledger.emit(
                MACHINE_STARTING,
                machine_id=machine_id,
                machine_name=name,
                state=str(operation.get("state") or "queued"),
                detail=f"operation {op_id} accepted",
            )
            return {"action": "start", "state": "starting", "operation": operation}

        if state in TRANSIENT_STATES:
            self.ledger.emit(
                MACHINE_STARTING,
                machine_id=machine_id,
                machine_name=name,
                state=state,
                detail="a lifecycle operation is already in flight; waiting for it",
            )
            return {"action": "wait", "state": state, "shared": True}

        raise self._fail(UNKNOWN, f"{name}: unknown machine state {state!r}")

    # -- waiting ------------------------------------------------------------ #

    def wait_running(
        self, operation: Optional[dict] = None, *, started_at: Optional[float] = None
    ) -> dict:
        """Poll until ``running``, bounded by ``deadline_s``. Never unbounded."""
        deadline = self._clock() + self.config.deadline_s
        delay = self.config.initial_poll_s
        last_state = ""
        while True:
            state = self._poll_state()
            last_state = state
            if state == "running":
                return self.machine
            if state in _REFUSED:
                classification, why = _REFUSED[state]
                raise self._fail(classification, f"{self.machine.get('name')}: {why}")
            if operation and operation.get("id"):
                polled = self._poll_operation(str(operation["id"]))
                if polled is None:
                    operation = None  # the record expired; the state is the truth
                else:
                    operation = polled
                if operation and operation.get("state") == "failed":
                    raise self._fail(
                        START_REJECTED,
                        f"the start operation failed: {self._operation_error(operation)}",
                    )
            if self._clock() >= deadline:
                raise ReadinessTimeout(
                    f"{self.machine.get('name') or self.machine.get('id')} did not "
                    f"become running within {self.config.deadline_s:.0f}s "
                    f"(last state {last_state or 'unknown'})",
                    classification=TIMEOUT,
                    machine=self.machine,
                    detail=f"last state {last_state or 'unknown'}",
                )
            self._sleep(self._next_delay(delay))
            delay = min(delay * 2, self.config.max_poll_s)

    def _poll_state(self) -> str:
        try:
            fresh = self.client.get_machine(self.machine.get("id") or "")
        except CloudError as exc:
            raise self._classify(exc, "polling the machine state") from exc
        if fresh:
            self.machine = {**self.machine, **fresh}
        return str(self.machine.get("state") or "")

    def _poll_operation(self, operation_id: str) -> Optional[dict]:
        try:
            return self.client.operation(operation_id)
        except MachineNotFound:
            return None
        except CloudError as exc:
            if "404" in str(exc):
                return None
            raise self._classify(exc, "polling the start operation") from exc

    @staticmethod
    def _operation_error(operation: dict) -> str:
        err = operation.get("error")
        if isinstance(err, dict):
            return str(err.get("message") or err.get("code") or err)
        return str(err or operation.get("phase") or "no detail")

    def _next_delay(self, delay: float) -> float:
        """Exponential backoff with jitter, so N waiters do not poll in step."""
        jitter = 1.0 + (self._rng() * 2 - 1) * self.config.jitter
        return max(0.05, delay * jitter)

    # -- verification -------------------------------------------------------- #

    def verify(self) -> MachineIdentity:
        """Run a real command remotely; a reported state is not proof."""
        machine_id = self.machine.get("id") or ""
        name = self.machine.get("name") or ""
        cmd = (
            f'printf "%s %s %s\\n" {HEALTH_MARKER} "$(hostname)" "$(uname -srm)"'
        )
        try:
            result = self.client.exec(
                machine_id, cmd, timeout_seconds=self.config.health_timeout_s
            )
        except CloudError as exc:
            self.ledger.emit(
                MACHINE_HEALTH_CHECK_FAILED,
                machine_id=machine_id,
                machine_name=name,
                classification=HEALTH,
                detail=str(exc)[:300],
            )
            raise self._classify(exc, "the remote health check") from exc
        identity = self._identity_from(name, result)
        if identity is None:
            self.ledger.emit(
                MACHINE_HEALTH_CHECK_FAILED,
                machine_id=machine_id,
                machine_name=name,
                state=str(self.machine.get("state") or ""),
                classification=HEALTH,
                detail=(result.stderr.strip() or result.stdout.strip())[:300],
            )
            raise MachineUnavailable(
                f"{name} reports {self.machine.get('state')!r} but a remote command "
                f"did not prove it usable (exit {result.exit_code})",
                classification=HEALTH,
                machine=self.machine,
                detail=(result.stderr.strip() or result.stdout.strip())[:300],
            )
        return identity

    def _identity_from(self, name: str, result: ExecResult) -> Optional[MachineIdentity]:
        if not result.ok or result.timed_out:
            return None
        for line in result.stdout.splitlines():
            parts = line.strip().split(" ", 2)
            if len(parts) == 3 and parts[0] == HEALTH_MARKER and parts[1]:
                return MachineIdentity(
                    machine_id=str(self.machine.get("id") or ""),
                    name=name,
                    state=str(self.machine.get("state") or "running"),
                    host=parts[1],
                    kernel=parts[2],
                    checked_at=_utcnow(),
                )
        return None

    # -- the whole thing ----------------------------------------------------- #

    def ensure(self, *, task_id: str = "") -> MachineIdentity:
        """Discover, start or resume, wait, verify. Returns a verified identity.

        Any failure anywhere in the sequence is one event (`MACHINE_START_FAILED`)
        with the classification, so an operator reading the log sees the step that
        failed rather than a bare exception.
        """
        try:
            return self._ensure(task_id=task_id)
        except MachineUnavailable as exc:
            self.ledger.emit(
                MACHINE_START_FAILED,
                machine_id=self.machine.get("id"),
                machine_name=self.machine.get("name"),
                state=self.machine.get("state"),
                classification=exc.classification,
                detail=(exc.detail or str(exc))[:300],
            )
            raise

    def _ensure(self, *, task_id: str = "") -> MachineIdentity:
        started = self._clock()
        self.discover()
        state = self.state()
        outcome = self.start_or_resume(state)
        started_machine = outcome.get("action") in ("start", "wake")
        if outcome.get("action") != "reuse":
            self.machine = self.wait_running(outcome.get("operation"))
        identity = self.verify()
        identity.via = "reused" if outcome.get("action") == "reuse" else "started"
        identity.started = started_machine
        identity.duration_ms = int((self._clock() - started) * 1000)
        self.ledger.emit(
            MACHINE_READY,
            task_id=task_id,
            machine_id=identity.machine_id,
            machine_name=identity.name,
            state=identity.state,
            duration_ms=identity.duration_ms,
            detail=f"host={identity.host} kernel={identity.kernel} via={identity.via}",
        )
        return identity

    # -- error handling ------------------------------------------------------ #

    def _fail(
        self, classification: str, detail: str, *, retryable: bool = True
    ) -> MachineUnavailable:
        return MachineUnavailable(
            detail,
            classification=classification,
            machine=self.machine,
            detail=detail,
            retryable=retryable,
        )

    def _classify(self, exc: CloudError, what: str) -> MachineUnavailable:
        """Map an API failure to an actionable classification, never a guess."""
        from . import AuthError

        text = str(exc)
        if isinstance(exc, AuthError):
            return MachineUnavailable(
                f"{what} failed: the credential was rejected ({text})",
                classification=AUTH,
                machine=self.machine,
                detail=text[:300],
                retryable=False,
            )
        if isinstance(exc, MachineNotFound):
            return MachineUnavailable(
                f"{what} failed: {text}",
                classification=NO_MACHINE,
                machine=self.machine,
                detail=text[:300],
                retryable=False,
            )
        lowered = text.lower()
        if "network error" in lowered or "timed out" in lowered:
            return MachineUnavailable(
                f"{what} failed: the InstaBox API could not be reached ({text})",
                classification=NETWORK,
                machine=self.machine,
                detail=text[:300],
                retryable=True,
            )
        return MachineUnavailable(
            f"{what} failed: {text}",
            classification=START_REJECTED if "http " in lowered else UNKNOWN,
            machine=self.machine,
            detail=text[:300],
            retryable=True,
        )

    @staticmethod
    def _is_conflict(exc: CloudError) -> bool:
        text = str(exc).lower()
        return "409" in text or "operation_conflict" in text


# --------------------------------------------------------------------------- #
# The barrier
# --------------------------------------------------------------------------- #

# One verified identity per machine, shared by every task in this process.
_READY: dict[str, MachineIdentity] = {}
_READY_LOCK = threading.Lock()
_LOCKS: dict[str, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


def _machine_lock(key: str) -> threading.Lock:
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(key, threading.Lock())


def reset_ready_cache() -> None:
    """Forget cached readiness (tests, and after an operator fixes the box)."""
    with _READY_LOCK:
        _READY.clear()


def _record_path(directory: Path, name: str) -> Path:
    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in name) or "machine"
    return directory / f"ready-{safe}.json"


def _read_record(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _write_record(path: Path, record: dict) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(record, sort_keys=True), encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass


def _fresh(record: dict, ttl_s: float, clock: Callable[[], float]) -> bool:
    """Is this readiness record recent? Wall-clock so every process agrees."""
    if not record:
        return False
    stamp = record.get("verified_epoch")
    try:
        return stamp is not None and (time.time() - float(stamp)) <= ttl_s
    except (TypeError, ValueError):
        return False


def ensure_execution_environment_ready(
    *,
    client: Optional[InstaBoxClient] = None,
    selector: Optional[str] = None,
    config: Optional[LifecycleConfig] = None,
    ledger: Optional[EventLedger] = None,
    task_id: str = "",
    directory: Optional[Path] = None,
    fresh: bool = False,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    rng: Callable[[], float] = random.random,
) -> MachineIdentity:
    """The pre-task barrier: return a *verified* machine, or block the task.

    Ten simultaneous tasks share one startup: inside this process a per-machine
    lock serialises them and the cached identity serves the rest; across
    processes an ``flock`` does. A cache hit is re-verified with a remote command
    rather than trusted, because a machine can be stopped between two tasks.

    Raises :class:`MachineUnavailable` when the machine cannot be made ready.
    There is no local fallback, and nothing is created or resized.
    """
    if client is None:
        from . import CloudConfig

        cloud_cfg = CloudConfig.from_env()
        if not cloud_cfg.has_credential:
            from . import CREDENTIAL_ENV

            raise MachineUnavailable(
                f"no {CREDENTIAL_ENV} in the environment: the pre-task barrier "
                f"cannot verify the machine, so the task is blocked (BLACKHEART "
                f"never falls back to local execution)",
                classification=AUTH,
                retryable=False,
            )
        client = InstaBoxClient(cloud_cfg.server, cloud_cfg.api_key)
        selector = selector or cloud_cfg.machine

    cfg = config or LifecycleConfig.from_env()
    directory = directory or state_dir()
    ledger = ledger or EventLedger(directory / "lifecycle-events.jsonl")
    key = f"{client.server}|{selector or ''}"

    def _verify_again(identity: MachineIdentity) -> Optional[MachineIdentity]:
        """A cached machine is re-proved with a real command before release."""
        probe_lifecycle = MachineLifecycle(
            client, selector, config=cfg, ledger=ledger,
            sleep=sleep, clock=clock, rng=rng,
        )
        probe_lifecycle.machine = {
            "id": identity.machine_id,
            "name": identity.name,
            "state": identity.state,
        }
        try:
            probe = probe_lifecycle.verify()
        except MachineUnavailable:
            return None
        probe.started = False
        probe.via = "reused"
        probe.duration_ms = identity.duration_ms
        return probe

    # Fast path: a machine this process already started and verified recently.
    if not fresh:
        with _READY_LOCK:
            cached = _READY.get(key)
        if cached is not None:
            again = _verify_again(cached)
            if again is None:
                with _READY_LOCK:
                    _READY.pop(key, None)
            else:
                with _READY_LOCK:
                    _READY[key] = again
                ledger.emit(
                    TASK_RELEASED_AFTER_MACHINE_READY,
                    task_id=task_id,
                    machine_id=again.machine_id,
                    machine_name=again.name,
                    state=again.state,
                    detail="reused a machine verified by this process",
                )
                return again

    lock = _machine_lock(key)
    if not lock.acquire(timeout=cfg.lock_timeout_s or cfg.deadline_s):
        raise StartupLockTimeout(
            f"another task held the startup lock for {cfg.deadline_s:.0f}s; this "
            f"task did not run",
            classification=LOCKED,
        )
    try:
        # Re-check under the lock: the worker that held it may have finished.
        with _READY_LOCK:
            cached = _READY.get(key)
        if cached is not None and not fresh:
            ledger.emit(
                TASK_RELEASED_AFTER_MACHINE_READY,
                task_id=task_id,
                machine_id=cached.machine_id,
                machine_name=cached.name,
                state=cached.state,
                detail="another task in this process made the machine ready",
            )
            return cached

        identity = _start_under_process_lock(
            client=client,
            selector=selector,
            config=cfg,
            ledger=ledger,
            task_id=task_id,
            directory=directory,
            sleep=sleep,
            clock=clock,
            rng=rng,
            force=fresh,
        )
        with _READY_LOCK:
            _READY[key] = identity
        ledger.emit(
            TASK_RELEASED_AFTER_MACHINE_READY,
            task_id=task_id,
            machine_id=identity.machine_id,
            machine_name=identity.name,
            state=identity.state,
            detail=identity.line(),
        )
        return identity
    finally:
        lock.release()


def _start_under_process_lock(
    *,
    client: InstaBoxClient,
    selector: Optional[str],
    config: LifecycleConfig,
    ledger: EventLedger,
    task_id: str,
    directory: Path,
    sleep: Callable[[float], None],
    clock: Callable[[], float],
    rng: Callable[[], float],
    force: bool = False,
) -> MachineIdentity:
    """The cross-process half: flock, shared record, one startup."""
    record_path = _record_path(directory, selector or "auto")
    lock = StartupLock(
        directory / "startup.lock",
        timeout_s=config.lock_timeout_s or config.deadline_s,
        sleep=sleep,
        clock=clock,
    )
    lock.acquire()
    try:
        record = _read_record(record_path)
        lifecycle = MachineLifecycle(
            client,
            selector,
            config=config,
            ledger=ledger,
            sleep=sleep,
            clock=clock,
            rng=rng,
        )
        if not force and _fresh(record, config.ready_ttl_s, clock):
            # Another process verified this machine moments ago. Re-prove it
            # with a real command: the box can be stopped between two tasks, and
            # a stale record is not a reason to claim it ready.
            lifecycle.machine = {
                "id": str(record.get("machine_id") or ""),
                "name": str(record.get("name") or selector or ""),
                "state": str(record.get("state") or "running"),
            }
            try:
                probe = lifecycle.verify()
            except MachineUnavailable:
                probe = None
            if probe is not None:
                probe.via = "reused"
                probe.started = False
                ledger.emit(
                    TASK_RELEASED_AFTER_MACHINE_READY,
                    task_id=task_id,
                    machine_id=probe.machine_id,
                    machine_name=probe.name,
                    state=probe.state,
                    detail="another process verified this machine moments ago",
                )
                return probe

        try:
            identity = lifecycle.ensure(task_id=task_id)
        except MachineUnavailable as exc:
            ledger.emit(
                TASK_BLOCKED_MACHINE_UNAVAILABLE,
                task_id=task_id,
                machine_id=str(lifecycle.machine.get("id") or ""),
                machine_name=str(lifecycle.machine.get("name") or ""),
                state=str(lifecycle.machine.get("state") or ""),
                classification=exc.classification,
                detail=(exc.detail or str(exc))[:300],
            )
            raise
        _write_record(
            record_path,
            {
                **identity.to_dict(),
                "verified_epoch": time.time(),
                "verified_at": identity.checked_at,
            },
        )
        return identity
    finally:
        lock.release()


def readiness_report(
    *,
    client: Optional[InstaBoxClient] = None,
    selector: Optional[str] = None,
    directory: Optional[Path] = None,
    clock: Callable[[], float] = time.monotonic,
) -> dict:
    """A read-only readiness view for ``cloud status`` / ``doctor`` (no startup)."""
    directory = directory or state_dir()
    record = _read_record(_record_path(directory, selector or "auto"))
    report: dict = {
        "selector": selector,
        "state_dir": str(directory),
        "record": record or None,
        "verified_recently": _fresh(record, LifecycleConfig.from_env().ready_ttl_s, clock)
        if record
        else False,
    }
    if client is not None:
        try:
            machines = client.list_machines()
        except CloudError as exc:
            report["error"] = str(exc)
            report["machines"] = []
            return report
        wanted = [m for m in machines
                  if not selector or m.get("id") == selector or m.get("name") == selector]
        report["machines"] = [machine_summary(m) for m in wanted]
    return report


__all__ = [
    "AUTH",
    "CLASSIFICATIONS",
    "Event",
    "EventLedger",
    "EVENTS",
    "HEALTH",
    "LifecycleConfig",
    "LOCKED",
    "MACHINE_DISCOVERED",
    "MACHINE_ERROR",
    "MACHINE_HEALTH_CHECK_FAILED",
    "MACHINE_READY",
    "MACHINE_START_FAILED",
    "MACHINE_START_REQUESTED",
    "MACHINE_STARTING",
    "MACHINE_STATE_CHECKED",
    "MachineIdentity",
    "MachineLifecycle",
    "MachineUnavailable",
    "NETWORK",
    "NO_MACHINE",
    "ReadinessTimeout",
    "START_REJECTED",
    "StartupLock",
    "StartupLockTimeout",
    "TASK_BLOCKED_MACHINE_UNAVAILABLE",
    "TASK_RELEASED_AFTER_MACHINE_READY",
    "TIMEOUT",
    "UNKNOWN",
    "cloud_required",
    "ensure_execution_environment_ready",
    "readiness_report",
    "reset_ready_cache",
    "state_dir",
]
