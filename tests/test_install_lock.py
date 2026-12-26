"""One installer at a time, across processes.

F15 on the live host: two runs needed the same binary at the same moment, both
installed it, one replaced ``~/.blackheart/bin/forge`` while the other resolved
it, and the second run reported ``installer exited 0 but forge still does not
resolve`` -- a *healthy* toolchain read as broken. These tests pin the fix at the
level it failed on: two real processes, one lock file.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

import blackheart.toolchain.ensure as _ensure
from blackheart.toolchain.lockfile import InstallLockTimeout, single_flight

_HELPER = """
import json, os, sys, time
sys.path.insert(0, {root!r})
from pathlib import Path
from blackheart.toolchain.lockfile import install_lock_path, single_flight

root, tool, log, hold, marker = (Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3]),
                                 float(sys.argv[4]), sys.argv[5])
def note(text):
    with log.open("a", encoding="utf-8") as fh:
        fh.write(text + "\\n")
with single_flight(install_lock_path(root, tool)) as lock:
    note("start " + os.environ.get("ROLE", ""))
    time.sleep(hold)
    if marker:
        Path(marker).parent.mkdir(parents=True, exist_ok=True)
        Path(marker).write_text("installed", encoding="utf-8")
    note("end " + os.environ.get("ROLE", ""))
    print(json.dumps(lock))
"""


def _spawn(root: Path, tool: str, log: Path, hold: float, marker: str = "",
           role: str = "") -> subprocess.Popen:
    script = _HELPER.format(root=str(Path(__file__).resolve().parents[1]))
    env = {"PATH": "/usr/bin:/bin", "ROLE": role}
    return subprocess.Popen([sys.executable, "-c", script, str(root), tool,
                             str(log), str(hold), marker], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True)


def test_two_processes_never_hold_the_install_lock_at_once(tmp_path: Path) -> None:
    """The visible defect: the recipe ran twice, interleaved."""
    log = tmp_path / "lock.log"
    first = _spawn(tmp_path, "forge", log, 0.6, role="first")
    time.sleep(0.15)          # let the first process take the lock
    second = _spawn(tmp_path, "forge", log, 0.0, role="second")
    assert first.wait(timeout=60) == 0
    assert second.wait(timeout=60) == 0

    lines = log.read_text(encoding="utf-8").split()
    events = [f"{lines[i]} {lines[i + 1]}" for i in range(0, len(lines), 2)]
    assert events == ["start first", "end first", "start second", "end second"], events
    waited = json.loads(second.stdout.read())["waited"]
    assert waited > 0.3, waited


def test_a_run_finds_the_tool_the_process_it_waited_for_installed(
        tmp_path: Path, monkeypatch) -> None:
    """The point of the lock: re-resolve *inside* it, and do not install again."""
    monkeypatch.setattr(_ensure, "HOME_ROOT", tmp_path)
    binary = tmp_path / "bin" / "fake-tool"
    log = tmp_path / "lock.log"
    holder = _spawn(tmp_path, "fake-tool", log, 0.7, marker=str(binary))

    ran: list[list[str]] = []

    def resolver(name: str):
        return str(binary) if binary.exists() else None

    def runner(command: list[str]):
        ran.append(command)
        return 0, "should not have run"

    time.sleep(0.2)           # the holder owns the lock before ensure_tool starts
    report = _ensure.ensure_tool("fake-tool", install=True, runner=runner,
                                 resolver=resolver)
    assert holder.wait(timeout=60) == 0

    assert report["present"] is True
    assert report["installed"] is False, report
    assert "another process" in report["reason"]
    assert report["lock"]["waited"] > 0.2
    assert ran == [], "the recipe must not run a second time"


def test_the_package_manager_lock_is_taken_for_apt_only(monkeypatch) -> None:
    """apt/dpkg has one global database; pip and npm must not wait on it."""
    taken: list[Path] = []

    class _Lock:
        def __init__(self, path):
            taken.append(Path(path))

        def __enter__(self):
            return {"waited": 0.0}

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(_ensure, "single_flight", lambda path, **kw: _Lock(path))
    calls: list[list[str]] = []
    run = _ensure._apt_serialised(lambda command: calls.append(command) or (0, ""))

    run(["apt-get", "install", "-y", "jq"])
    run(["pip", "install", "semgrep"])
    assert len(taken) == 1 and taken[0].name == "apt.lock"
    assert calls == [["apt-get", "install", "-y", "jq"], ["pip", "install", "semgrep"]]


def test_a_lock_that_never_frees_is_reported_not_ignored(tmp_path: Path) -> None:
    """A stuck holder makes the run say so; it never installs outside the lock."""
    path = tmp_path / "locks" / "forge.lock"
    holder = _spawn(tmp_path, "forge", tmp_path / "lock.log", 1.0)
    time.sleep(0.25)
    started = time.monotonic()
    with pytest.raises(InstallLockTimeout) as exc:
        with single_flight(path, timeout=0.2):
            pass
    waited = time.monotonic() - started
    assert "another process held" in str(exc.value), str(exc.value)
    assert waited >= 0.2, waited
    holder.wait(timeout=60)
