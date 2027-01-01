"""Run this repository's own work on the machine, not in the chat's sandbox.

``blackheart cloud session -- blackheart pipeline --source ...`` does four things
in one command:

  1. the pre-task barrier (discover, start or resume, wait, verify remotely);
  2. **sync the working tree** to the engagement directory as one archive;
  3. run the command there, with the tree on ``PYTHONPATH`` and the machine's own
     ``python3``, so ``python3 -m blackheart`` is the repository that was synced;
  4. fetch the artifacts the run declares, verifying each SHA-256.

The credential is never sent to the machine: the archive and the environment
carry no key, and a nested ``blackheart cloud`` call there fails closed with
"no InstaBox credential" instead of reaching back out. The session marks its own
environment with ``BLACKHEART_CLOUD_SESSION=1`` so the local-work guard
(:mod:`blackheart.cloud.policy`) lets the command run where it now is.

The sync is a copy of the working tree, not a git clone: ``.git`` and the heavy
untracked trees (vendored dependencies, virtualenvs, caches, the private research
store) are excluded, and an archive over the cap is refused with the paths that
made it large rather than truncated silently.
"""

from __future__ import annotations

import io
import os
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from . import CloudError, RemoteExecutionError
from .run import Artifact, CloudRunner
from .policy import ENV_ALLOW_LOCAL, ENV_SESSION

#: Never synced, at any depth: history and per-interpreter state.
EXCLUDE_ANYWHERE = frozenset({
    ".git", ".hg", ".svn", "__pycache__", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", ".tox", ".eggs", "node_modules", ".venv", "venv", "env",
})
#: Never synced, but only at the repository root: vendored dependencies and the
#: private research store. Matching these at any depth would drop
#: ``blackheart/research/`` -- the package the model imports -- which is exactly
#: what the first version of this module did.
EXCLUDE_TOP_LEVEL = frozenset({
    "vendor", "research", "dist", "build", ".openhands", ".agent_tmp",
    "corpus", "out", "artifacts",
})
#: Kept for callers that only want the union.
EXCLUDE_DIRS = EXCLUDE_ANYWHERE | EXCLUDE_TOP_LEVEL
EXCLUDE_SUFFIXES = (".pyc", ".pyo", ".so", ".o", ".a", ".qcow2", ".iso", ".whl")

#: This repository's working tree is ~58 MiB; the cap leaves room to grow and
#: keeps the upload one request. A tree past it is refused, not truncated.
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024


@dataclass
class RepoSync:
    """What was sent: the archive's digest, size, file count and the paths left out."""

    archive_sha256: str
    size: int
    files: int
    excluded: list = field(default_factory=list)
    remote_path: str = ""

    def to_dict(self) -> dict:
        return {
            "archive_sha256": self.archive_sha256,
            "size": self.size,
            "files": self.files,
            "excluded": self.excluded[:20],
            "excluded_total": len(self.excluded),
            "remote_path": self.remote_path,
        }


def _iter_files(root: Path) -> Iterable[tuple[Path, str]]:
    """Yield ``(path, relative name)`` for every file worth syncing."""
    for dirpath, dirnames, filenames in os.walk(root):
        at_root = Path(dirpath) == root
        blocked = EXCLUDE_ANYWHERE | (EXCLUDE_TOP_LEVEL if at_root else frozenset())
        dirnames[:] = sorted(d for d in dirnames if d not in blocked)
        for name in sorted(filenames):
            if name.endswith(EXCLUDE_SUFFIXES):
                continue
            path = Path(dirpath) / name
            if path.is_symlink() or not path.is_file():
                continue
            yield path, str(path.relative_to(root))


def build_archive(root: Path) -> tuple[bytes, RepoSync]:
    """Tar the working tree into memory, refusing an oversized archive."""
    import hashlib

    root = Path(root).resolve()
    buffer = io.BytesIO()
    excluded: list = []
    files = 0
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for path, rel in _iter_files(root):
            try:
                tar.add(str(path), arcname=rel, recursive=False)
                files += 1
            except OSError as exc:  # unreadable file: name it, keep going
                excluded.append(f"{rel} ({exc.strerror or exc})")
            if buffer.tell() > MAX_ARCHIVE_BYTES:
                raise CloudError(
                    "the working tree is larger than the 128 MiB sync cap; "
                    "exclude the large paths (or name a narrower --repo) and retry "
                    f"-- last file: {rel}"
                )
    data = buffer.getvalue()
    sync = RepoSync(
        archive_sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
        files=files,
        excluded=excluded,
    )
    return data, sync


def sync_repo(runner: CloudRunner, repo: Path, *, remote_name: str = "repo.tar.gz") -> RepoSync:
    """Upload the tree and extract it into the engagement directory."""
    data, sync = build_archive(repo)
    remote_archive = f"{runner.remote_dir}/{remote_name}"
    resp = runner.put_artifact(remote_name, data)
    remote_hash = resp.get("sha256", "")
    if remote_hash and remote_hash != sync.archive_sha256:
        raise RemoteExecutionError(
            f"the machine stored a different archive: local={sync.archive_sha256} "
            f"remote={remote_hash}"
        )
    sync.remote_path = remote_archive
    runner.execute(
        f"mkdir -p repo && tar -xzf {remote_name} -C repo && "
        f"test -d repo/blackheart && echo SYNCED",
        timeout_seconds=120,
        check=True,
    )
    return sync


def remote_command(command: str) -> tuple[str, str]:
    """The command as the machine must run it, and the note when it was rewritten.

    The machine runs the synced tree on ``PYTHONPATH`` with its own ``python3``;
    it has no ``blackheart`` console script installed, so ``blackheart hunt …``
    exits ``127`` there (measured 2026-12-31). A leading ``blackheart`` token is
    the operator's own spelling of this CLI, so it becomes
    ``python3 -m blackheart`` -- and the rewrite is said out loud, never silent.
    """
    stripped = command.strip()
    head, _, tail = stripped.partition(" ")
    if head != "blackheart":
        return command, ""
    rest = f" {tail}" if tail else ""
    return f"python3 -m blackheart{rest}", (
        "the machine has no `blackheart` console script: it runs `python3 -m blackheart`"
    )


def session_env(runner: CloudRunner) -> dict:
    """The environment the remote run gets: the tree, and *no* credential.

    ``BLACKHEART_CLOUD_SESSION=1`` tells the local-work guard this process is the
    remote run. ``BLACKHEART_ALLOW_LOCAL`` is cleared so a stray export in the
    chat cannot follow the work out to the machine.
    """
    return {
        "PYTHONPATH": f"{runner.remote_dir}/repo",
        ENV_SESSION: "1",
        ENV_ALLOW_LOCAL: "0",
        # Nested cloud work is refused there: the credential stays here.
        "BLACKHEART_REQUIRE_CLOUD": "0",
    }


def run_session(
    runner: CloudRunner,
    repo: Path,
    command: str,
    *,
    timeout_seconds: Optional[int] = None,
    sync: Optional[RepoSync] = None,
) -> tuple[object, RepoSync]:
    """Sync the tree and run ``command`` inside it on the machine."""
    sync = sync or sync_repo(runner, repo)
    res = runner.execute(
        command,
        cwd=f"{runner.remote_dir}/repo",
        envs=session_env(runner),
        timeout_seconds=timeout_seconds,
        check=False,
    )
    return res, sync


#: The detached run's own files, in the synced tree's parent on the machine.
RUN_SCRIPT = "run.cmd"
RUN_LOG = "run.log"
RUN_EXIT = "run.exit"


def _sh_single_quote(text: str) -> str:
    """Quote ``text`` for sh, including the single quotes inside it."""
    return "'" + text.replace("'", "'\\''") + "'"


def start_detached(
    runner: CloudRunner,
    repo: Path,
    command: str,
    *,
    timeout_seconds: Optional[int] = None,
    sync: Optional[RepoSync] = None,
) -> tuple[dict, RepoSync]:
    """Sync the tree and start ``command`` in the background on the machine.

    One API call is capped at 600 s, so a search that legitimately runs longer
    cannot be a single exec: it would be cut off half way and read as a crash.
    A detached run writes ``run.log`` and ``run.exit`` beside the tree, and
    :func:`read_run_status` reports the truth from those files -- running, or the
    command's own exit code -- however long it took.
    """
    sync = sync or sync_repo(runner, repo)
    script = f"{runner.remote_dir}/{RUN_SCRIPT}"
    start = (
        f"printf '%s' {_sh_single_quote(command)} > {script} && "
        f"cd {runner.remote_dir}/repo && "
        f"rm -f {runner.remote_dir}/{RUN_EXIT} && "
        f"(nohup sh {script} > {runner.remote_dir}/{RUN_LOG} 2>&1; "
        f"echo $? > {runner.remote_dir}/{RUN_EXIT}) > /dev/null 2>&1 & "
        f"echo STARTED"
    )
    res = runner.execute(
        start,
        cwd=f"{runner.remote_dir}/repo",
        envs=session_env(runner),
        timeout_seconds=60,
        check=False,
    )
    out = getattr(res, "stdout", "") or ""
    if "STARTED" not in out:
        raise RemoteExecutionError(
            "the detached run did not start: " + (out[-400:] or "no output")
        )
    return {"started": True, "log": f"{runner.remote_dir}/{RUN_LOG}",
            "exit_file": f"{runner.remote_dir}/{RUN_EXIT}"}, sync


def read_run_status(runner: CloudRunner, *, tail_bytes: int = 2000) -> dict:
    """The detached run's state, read from the files it writes on the machine."""
    probe = (
        f"if [ -f {runner.remote_dir}/{RUN_EXIT} ]; then "
        f"echo \"BLACKHEART_EXIT=$(cat {runner.remote_dir}/{RUN_EXIT})\"; "
        f"else echo BLACKHEART_EXIT=RUNNING; fi; "
        f"tail -c {int(tail_bytes)} {runner.remote_dir}/{RUN_LOG} 2>/dev/null || true"
    )
    res = runner.execute(probe, timeout_seconds=60, check=False)
    out = getattr(res, "stdout", "") or ""
    status = "MISSING"
    exit_code: Optional[int] = None
    for line in out.splitlines():
        if line.startswith("BLACKHEART_EXIT="):
            value = line.split("=", 1)[1].strip()
            if value == "RUNNING":
                status = "RUNNING"
            else:
                status = "DONE"
                try:
                    exit_code = int(value)
                except ValueError:
                    exit_code = None
    body = out.split("\n", 1)[1] if "\n" in out else ""
    return {"status": status, "exit_code": exit_code, "tail": body.strip()}


def fetch_artifacts(
    runner: CloudRunner, specs: Iterable[str]
) -> list:
    """Fetch ``REMOTE[:NAME]`` specs, verifying each hash."""
    artifacts: list[Artifact] = []
    for spec in specs:
        remote, _, name = spec.partition(":")
        artifacts.append(runner.fetch_artifact(remote, name=name or None))
    return artifacts


__all__ = [
    "EXCLUDE_ANYWHERE",
    "EXCLUDE_DIRS",
    "EXCLUDE_TOP_LEVEL",
    "MAX_ARCHIVE_BYTES",
    "RepoSync",
    "RUN_EXIT",
    "RUN_LOG",
    "RUN_SCRIPT",
    "build_archive",
    "fetch_artifacts",
    "read_run_status",
    "run_session",
    "session_env",
    "start_detached",
    "sync_repo",
]
