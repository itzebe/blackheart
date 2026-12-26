"""One installer at a time, across processes.

``ensure_tool`` installs a binary the moment a run needs it, so two runs that
need the same tool at the same moment used to install it twice, into the same
prefix. The visible symptom was a *healthy* tool reported missing: one process
replaced ``~/.blackheart/bin/forge`` while another resolved it, the second run
reported ``installer exited 0 but forge still does not resolve``, and the whole
toolchain stage read ``MISSING`` for tools that were installed.

This module is the single-flight primitive that removes the race: an advisory
exclusive ``flock`` on a per-tool (and one global, for apt) lock file, taken
before the recipe runs. The caller **re-resolves after the lock is acquired**,
because the tool it was about to install may be there already -- installed by
the process it was waiting for.

Two rules are load-bearing:

* a lock that cannot be taken is reported, never ignored silently: the caller
  gets ``waited``/``reason`` and can say "another run is installing this";
* the lock is advisory and POSIX-only. Where ``fcntl`` is unavailable the
  context manager degrades to a no-op and says so (``supported=False``), because
  failing every install on an exotic host would be worse than the race.
"""

from __future__ import annotations

import contextlib
import time
from pathlib import Path
from typing import Any, Iterator, Optional

try:  # pragma: no cover - platform dependent
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None  # type: ignore[assignment]

#: How long a run waits for another process's install before giving up. A pip
#: install of a heavy tool (slither's deps, halmos) can take minutes.
DEFAULT_LOCK_TIMEOUT_S = 1800.0

#: Poll interval while the lock is held by someone else.
_POLL_S = 0.05


class InstallLockTimeout(RuntimeError):
    """Raised when another process held the install lock past the deadline."""


@contextlib.contextmanager
def single_flight(path: str | Path,
                  *,
                  timeout: float = DEFAULT_LOCK_TIMEOUT_S) -> Iterator[dict]:
    """Hold an exclusive lock on ``path``; yield what happened.

    The yielded dict carries ``supported`` (whether ``flock`` exists),
    ``waited`` (seconds spent waiting) and ``reason`` (empty on success, or why
    the lock was not taken). ``InstallLockTimeout`` is raised when the deadline
    passes, so a caller never runs a recipe it believes is exclusive when it is
    not.
    """
    target = Path(path)
    outcome: dict[str, Any] = {"path": str(target), "supported": fcntl is not None,
                               "waited": 0.0, "reason": ""}
    if fcntl is None:  # pragma: no cover - non-POSIX
        outcome["reason"] = "flock is unavailable on this platform; not serialised"
        yield outcome
        return

    target.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    handle = open(target, "a+", encoding="utf-8")
    try:
        while True:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                waited = time.monotonic() - started
                if waited >= timeout:
                    outcome["waited"] = waited
                    outcome["reason"] = (
                        f"another process held {target} for {waited:.1f}s "
                        f"(limit {timeout:g}s)")
                    raise InstallLockTimeout(outcome["reason"]) from None
                time.sleep(_POLL_S)
        waited = time.monotonic() - started
        outcome["waited"] = waited
        if waited > _POLL_S:
            outcome["reason"] = (f"waited {waited:.1f}s for another "
                                 "process's install")
        yield outcome
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        handle.close()


def install_lock_path(root: str | Path, tool: str) -> Path:
    """The per-tool lock file under the install root (``~/.blackheart``)."""
    return Path(root) / "locks" / f"{tool.casefold().replace('/', '_')}.lock"


def apt_lock_path(root: str | Path) -> Path:
    """The one global lock for ``apt``/``dpkg``, which cannot run concurrently."""
    return Path(root) / "locks" / "apt.lock"


def lock_holder(path: str | Path) -> Optional[int]:
    """The pid recorded in ``path``, if any (diagnostics only, never authority)."""
    try:
        text = Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return int(text) if text.isdigit() else None
