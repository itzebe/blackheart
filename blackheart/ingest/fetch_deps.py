"""Materialise a target's pinned dependencies so the model can read the bases.

The scanner reads a tree's own contracts; the contracts they inherit (``Ownable``,
``ERC20Upgradeable``) live under ``lib/`` / ``node_modules`` and are git submodules
a plain clone does not check out. Without them an inherited ``onlyOwner`` reads as
an unknown identifier and an inherited ``_mint`` as an unresolved call -- the tree's
largest source-model gap, and a *data* gap, not a modelling one.

This runs the target's own pinned ``git submodule update --init`` for the
submodules named in ``.gitmodules`` (with the revision recorded in
``foundry.lock``), read-only, so ``ingest`` / ``model-gaps`` read the **real**
dependency instead of reporting an unresolved import. It never assumes a guard:
the point is to put the actual source on disk.

Safety. Only an ``https://`` submodule URL is fetched by default: a ``file://``,
``ssh://``, ``git@`` or ``ext::`` URL could read the operator's host or, for
``ext::``, run a command. The clone is read-only and no fetched code is executed.
Fetching is opt-in; ``allow_local`` exists only for the offline test suite.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

__all__ = [
    "PinnedSubmodule",
    "SubmoduleResult",
    "FetchReport",
    "read_pinned_submodules",
    "fetch_dependencies",
]

_GITMODULES_SECTION = re.compile(r'^\[submodule\s+"([^"]+)"\]\s*$')
_GITMODULES_KV = re.compile(r'^\s*(path|url)\s*=\s*(.+?)\s*$')
_HTTPS = re.compile(r"^https://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+$")
_LOCAL = re.compile(r"^(?:file://)?/")  # an absolute path or file:// URL (tests only)


@dataclass(frozen=True)
class PinnedSubmodule:
    path: str
    url: str
    rev: str = ""
    tag: str = ""

    def to_dict(self) -> dict:
        return {"path": self.path, "url": self.url, "rev": self.rev, "tag": self.tag}


@dataclass(frozen=True)
class SubmoduleResult:
    path: str
    status: str  # fetched | present | refused | failed
    detail: str = ""

    def to_dict(self) -> dict:
        return {"path": self.path, "status": self.status, "detail": self.detail}


@dataclass
class FetchReport:
    root: str
    results: tuple[SubmoduleResult, ...] = ()

    @property
    def fetched(self) -> list[SubmoduleResult]:
        return [r for r in self.results if r.status == "fetched"]

    @property
    def blocked(self) -> list[SubmoduleResult]:
        return [r for r in self.results if r.status in ("refused", "failed")]

    @property
    def ok(self) -> bool:
        return not self.blocked

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "results": [r.to_dict() for r in self.results],
            "fetched": len(self.fetched),
            "blocked": len(self.blocked),
        }

    def render(self) -> str:
        if not self.results:
            return "dependencies: no pinned submodules declared (.gitmodules absent)"
        present = sum(1 for r in self.results if r.status == "present")
        lines = [f"dependencies: {len(self.fetched)} fetched, {present} present, "
                 f"{len(self.blocked)} blocked"]
        for r in self.results:
            if r.status != "present":
                suffix = f" - {r.detail}" if r.detail else ""
                lines.append(f"  {r.status:8s} {r.path}{suffix}")
        return "\n".join(lines)


def _parse_foundry_lock(root: Path) -> dict[str, tuple[str, str]]:
    """``path -> (rev, tag)`` from ``foundry.lock`` (best-effort)."""
    lock = root / "foundry.lock"
    if not lock.is_file():
        return {}
    try:
        data = json.loads(lock.read_text(errors="ignore") or "{}")
    except (ValueError, OSError):
        return {}
    if not isinstance(data, dict):
        return {}
    out: dict[str, tuple[str, str]] = {}
    for path, info in data.items():
        if not isinstance(info, dict):
            continue
        rev = str(info.get("rev") or "")
        tag = ""
        tag_info = info.get("tag")
        if isinstance(tag_info, dict):
            tag = str(tag_info.get("name") or "")
            rev = rev or str(tag_info.get("rev") or "")
        out[str(path).rstrip("/")] = (rev, tag)
    return out


def read_pinned_submodules(root: str | Path) -> tuple[PinnedSubmodule, ...]:
    """Every submodule declared in ``.gitmodules``, with its ``foundry.lock`` pin."""
    root = Path(root)
    gitmodules = root / ".gitmodules"
    if not gitmodules.is_file():
        return ()
    lock = _parse_foundry_lock(root)
    blocks: list[dict[str, str]] = []
    current: Optional[dict[str, str]] = None
    for line in gitmodules.read_text(errors="ignore").splitlines():
        if _GITMODULES_SECTION.match(line.strip()):
            if current is not None:
                blocks.append(current)
            current = {"path": "", "url": ""}
            continue
        if current is not None:
            kv = _GITMODULES_KV.match(line)
            if kv:
                current[kv.group(1)] = kv.group(2).strip()
    if current is not None:
        blocks.append(current)
    subs: list[PinnedSubmodule] = []
    for block in blocks:
        path, url = block.get("path", ""), block.get("url", "")
        if not path or not url:
            continue
        rev, tag = lock.get(path.rstrip("/"), ("", ""))
        subs.append(PinnedSubmodule(path=path, url=url, rev=rev, tag=tag))
    return tuple(subs)


def _url_allowed(url: str, allow_local: bool) -> tuple[bool, str]:
    if _HTTPS.match(url):
        return True, ""
    if allow_local and _LOCAL.match(url):
        return True, ""
    scheme = url.split("://", 1)[0] if "://" in url else (
        "scp" if "@" in url.split("/", 1)[0] else "path")
    return False, (f"refusing a non-HTTPS submodule URL ({scheme}); "
                   "only https:// is fetched")


def _run_git(args: list[str], *, cwd: Optional[Path] = None,
             timeout: float = 600) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args], cwd=str(cwd) if cwd else None, capture_output=True,
        text=True, timeout=timeout, check=False)


def _fetch_one(run: Callable[..., subprocess.CompletedProcess], root: Path,
               sub: PinnedSubmodule, target: Path, timeout: float) -> SubmoduleResult:
    # Prefer the project's own pinned update: it checks out the exact gitlink SHA.
    if (root / ".git").exists():
        proc = run(["submodule", "update", "--init", "--depth", "1", sub.path],
                   cwd=root, timeout=timeout)
        if proc.returncode == 0 and target.is_dir() and any(target.iterdir()):
            return SubmoduleResult(sub.path, "fetched", sub.tag or sub.rev or "submodule")
    # A non-git tree (or a failed submodule update): clone the validated URL.
    if target.exists():
        shutil.rmtree(target, ignore_errors=True)
    proc = run(["clone", "--depth", "1", sub.url, str(target)], timeout=timeout)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "git clone failed").strip()[:300]
        return SubmoduleResult(sub.path, "failed", err)
    if sub.rev:
        run(["fetch", "--depth", "1", "origin", sub.rev], cwd=target, timeout=timeout)
        checkout = run(["checkout", "--detach", sub.rev], cwd=target, timeout=timeout)
        if checkout.returncode != 0:
            return SubmoduleResult(
                sub.path, "fetched",
                f"cloned {sub.url} (rev {sub.rev} not checked out)")
    return SubmoduleResult(sub.path, "fetched", sub.tag or sub.rev or sub.url)


def fetch_dependencies(root: str | Path, *, allow_local: bool = False,
                       timeout: float = 600,
                       runner: Optional[Callable[..., subprocess.CompletedProcess]] = None
                       ) -> FetchReport:
    """Materialise every absent pinned submodule under ``root``, https-only.

    Idempotent: a submodule already on disk is ``present`` and is not touched. A
    non-HTTPS URL is ``refused`` with its scheme, never fetched. Returns a report
    of every submodule's outcome so the caller can render or persist it.
    """
    root_path = Path(root).resolve()
    run = runner or _run_git
    results: list[SubmoduleResult] = []
    for sub in read_pinned_submodules(root_path):
        target = root_path / sub.path
        if target.is_dir() and any(target.iterdir()):
            results.append(SubmoduleResult(sub.path, "present", "already present"))
            continue
        allowed, reason = _url_allowed(sub.url, allow_local)
        if not allowed:
            results.append(SubmoduleResult(sub.path, "refused", reason))
            continue
        results.append(_fetch_one(run, root_path, sub, target, timeout))
    return FetchReport(str(root_path), tuple(results))
