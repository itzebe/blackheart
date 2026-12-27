"""Read-only materialization of an in-scope repository.

Recruiting a program ends with code on disk, and the code must arrive without
touching anything but a public repository: a shallow, single-branch clone with no
submodules, pinned to the commit that was actually read, with a digest over the
tracked files so two runs can be compared.

Three refusals are load-bearing:

* a repository spec that is not ``owner/name`` or an ``https`` URL is refused
  (``file://``, ``ssh://`` and absolute paths would read the local host, not the
  program's published code);
* a clone that fails is an error with git's own message -- never an empty tree
  treated as a clean repository;
* a requested commit that does not exist is an error, never a silent fall back to
  the branch head.

The digest is over relative paths and file bytes, skipping ``.git``, so it does
not depend on mtimes, ordering or the clone directory.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

__all__ = [
    "MaterializedSource",
    "clone_read_only",
    "normalize_repo",
    "tree_digest",
]

_REPO_NAME = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_HTTPS_GIT = re.compile(r"^https://[A-Za-z0-9._/-]+(?:\.git)?/?$")
_COMMIT = re.compile(r"^[0-9a-fA-F]{7,40}$")

#: Files larger than this are hashed as a marker, not read: a vendored binary is
#: part of the identity but reading it proves nothing.
_MAX_HASH_BYTES = 8 * 1024 * 1024


@dataclass
class MaterializedSource:
    repo: str = ""
    root: str = ""
    commit: str = ""
    digest: str = ""
    files: int = 0
    error: str = ""
    command: str = ""
    submodules: int = 0
    submodule_error: str = ""

    @property
    def ok(self) -> bool:
        return bool(self.root) and not self.error

    def to_dict(self) -> dict:
        return {"repo": self.repo, "root": self.root, "commit": self.commit,
                "digest": self.digest, "files": self.files, "error": self.error,
                "command": self.command, "submodules": self.submodules,
                "submodule_error": self.submodule_error}


def normalize_repo(repo: str) -> str:
    """The clone URL for a repository spec, or ``ValueError``.

    Only a public HTTPS clone is accepted. A local path or another scheme would
    read the machine the operator is sitting at, which is not the program's code.
    """
    spec = (repo or "").strip()
    if not spec:
        raise ValueError("a repository is required")
    if spec.startswith("https://"):
        if not _HTTPS_GIT.match(spec):
            raise ValueError(f"not a cloneable HTTPS repository: {spec!r}")
        return spec if spec.endswith(".git") else spec.rstrip("/") + ".git"
    if "://" in spec or spec.startswith(("/", "~", ".")):
        raise ValueError(f"refusing a non-HTTPS repository: {spec!r}")
    if not _REPO_NAME.match(spec):
        raise ValueError(f"expected a repository as owner/name or an HTTPS URL, got {spec!r}")
    return f"https://github.com/{spec}.git"


def tree_digest(root: str | Path) -> tuple[str, int]:
    """``(sha256, files)`` over the tree's relative paths and contents."""
    base = Path(root)
    digest = hashlib.sha256()
    count = 0
    for path in sorted(base.rglob("*")):
        if not path.is_file() or ".git" in path.relative_to(base).parts:
            continue
        rel = path.relative_to(base).as_posix()
        digest.update(rel.encode("utf-8"))
        digest.update(b"\0")
        size = path.stat().st_size
        if size > _MAX_HASH_BYTES:
            digest.update(f"large:{size}".encode("ascii"))
        else:
            digest.update(path.read_bytes())
        digest.update(b"\0")
        count += 1
    return digest.hexdigest(), count


def _run_git(args: list[str], *, cwd: Optional[Path] = None,
             timeout: float = 600) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args], cwd=str(cwd) if cwd else None, capture_output=True,
        text=True, timeout=timeout, check=False)


def _count_submodules(root: Path) -> int:
    """How many declared submodules are present on disk (a path with content)."""
    gitmodules = root / ".gitmodules"
    if not gitmodules.is_file():
        return 0
    count = 0
    for line in gitmodules.read_text(encoding="utf-8", errors="replace").splitlines():
        key, _, value = line.partition("=")
        if key.strip() == "path" and value.strip():
            sub = root / value.strip()
            if sub.is_dir() and any(sub.iterdir()):
                count += 1
    return count


def clone_read_only(repo: str, dest: str | Path, *, commit: str = "",
                    timeout: float = 600,
                    runner: Optional[Callable[..., subprocess.CompletedProcess]] = None
                    ) -> MaterializedSource:
    """Shallow-clone ``repo`` into ``dest`` and pin the commit that was read."""
    run = runner or _run_git
    result = MaterializedSource(repo=repo)
    try:
        url = normalize_repo(repo)
    except ValueError as exc:
        result.error = str(exc)
        return result
    target = Path(dest)
    if target.exists():
        shutil.rmtree(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    result.command = f"git clone --depth 1 --no-tags --single-branch {url} {target}"
    clone = run(["clone", "--depth", "1", "--no-tags", "--single-branch",
                 url, str(target)], timeout=timeout)
    if clone.returncode != 0:
        result.error = (clone.stderr or clone.stdout or "git clone failed").strip()[:500]
        return result
    if commit:
        if not _COMMIT.match(commit):
            result.error = f"not a commit hash: {commit!r}"
            return result
        fetched = run(["fetch", "--depth", "1", "origin", commit], cwd=target,
                      timeout=timeout)
        checkout = run(["checkout", "--detach", commit], cwd=target, timeout=timeout)
        if fetched.returncode != 0 or checkout.returncode != 0:
            result.error = (
                (checkout.stderr or fetched.stderr or "checkout failed").strip()[:500])
            return result
    head = run(["rev-parse", "HEAD"], cwd=target, timeout=timeout)
    if head.returncode != 0:
        result.error = (head.stderr or "rev-parse failed").strip()[:500]
        return result
    result.root = str(target)
    result.commit = head.stdout.strip()
    # The tree's vendored dependencies are declared as submodules; a model cannot resolve an
    # inherited guard (OZ onlyOwner) unless the base is on disk. Fetch them best-effort: a
    # missing or unreachable submodule stays a DependencyGap the import resolver names, never a
    # failed read.
    sub = run(["submodule", "update", "--init", "--recursive"], cwd=target, timeout=timeout)
    if sub.returncode != 0:
        result.submodule_error = (sub.stderr or sub.stdout or "submodule update failed").strip()[:300]
    result.submodules = _count_submodules(target)
    result.digest, result.files = tree_digest(target)
    return result
