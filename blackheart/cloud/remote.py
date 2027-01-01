"""Route a command to the InstaBox machine, or run it here. One seam, one contract.

Every external tool the repository runs goes through one default invoke
(``engines.external.run_external``'s runner), so routing execution is a property
of that seam rather than a change to eighty call sites. ``run_command`` returns a
``subprocess.CompletedProcess`` either way, so a caller cannot tell -- and cannot
accidentally depend on -- which host answered.

Remote execution is opt-in per process (``BLACKHEART_EXECUTE_REMOTE=1``) because
a remote host does not have the caller's tree: enabling it says "this work runs on
the machine", and a path that only exists here is a failure reported as one, never
silently retried locally.
"""

from __future__ import annotations

import os
import shlex
import subprocess
from typing import Mapping, Optional, Sequence

from .ssh import SSHTarget, SSHUnavailable

ENV_REMOTE = "BLACKHEART_EXECUTE_REMOTE"
_TRUTHY = {"1", "on", "true", "yes"}


def remote_enabled(env: Optional[Mapping[str, str]] = None) -> bool:
    """Route to the machine when one is configured, unless explicitly turned off.

    The operator's instruction is that work runs on the box, so a configured
    gateway is enough: BLACKHEART_EXECUTE_REMOTE=0 is the local override. A host
    with no gateway is unchanged, which is why CI behaves as before.
    """
    env = env if env is not None else os.environ
    value = env.get(ENV_REMOTE, "").strip().lower()
    if value:
        return value in _TRUTHY
    return SSHTarget.from_env(env) is not None


def run_command(cmd: Sequence[str], cwd: Optional[str] = None, timeout: int = 300, *,
                target: Optional[SSHTarget] = None,
                remote: Optional[bool] = None) -> subprocess.CompletedProcess:
    """Run one command on the machine when configured, else here.

    A refused or failed remote run is exit 255 with the gateway's own words: it is
    never retried locally, because a local retry would report a result the
    operator's machine never produced.
    """
    use_remote = remote_enabled() if remote is None else remote
    machine = target if target is not None else (SSHTarget.from_env() if use_remote else None)
    if machine is None:
        return subprocess.run(list(cmd), cwd=cwd, capture_output=True, text=True,
                              timeout=timeout, check=False)
    line = " ".join(shlex.quote(str(c)) for c in cmd)
    if cwd:
        line = f"cd {shlex.quote(str(cwd))} && {line}"
    try:
        out = machine.run(line, timeout=timeout)
    except SSHUnavailable as exc:
        return subprocess.CompletedProcess(list(cmd), 255, "", str(exc))
    return subprocess.CompletedProcess(list(cmd), 0, out, "")


def default_invoke(cmd, cwd, timeout):
    """The default ``run_external`` runner: the one seam every tool passes through."""
    return run_command(cmd, cwd=cwd, timeout=timeout)


def run_remote(command: Sequence[str], source: Optional[str] = None, *,
               remote_dir: str = "/tmp/blackheart-run", cwd: Optional[str] = None,
               target: Optional[SSHTarget] = None, timeout: int = 3600) -> dict:
    """Ship the source to the machine and run the command there.

    This is the half that makes the in-process engines run on the box: they need
    the tree, not only a binary. The result says which host answered, so a report
    can never imply local execution of remote work.
    """
    from .ssh import upload_tree

    machine = target if target is not None else SSHTarget.from_env()
    if machine is None:
        raise SSHUnavailable("no gateway configured: set BLACKHEART_INSTABOX_SSH")
    files = upload_tree(machine, source, remote_dir) if source else 0
    where = cwd or remote_dir
    line = "cd %s && %s" % (shlex.quote(where), " ".join(shlex.quote(str(c)) for c in command))
    out = machine.run(line, timeout=timeout)
    return {"host": f"{machine}", "files": files, "cwd": where, "output": out}
