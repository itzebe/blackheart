"""Materialise a target's pinned dependencies so the model can read the bases.

The scanner reads a tree's own contracts; the contracts they inherit (``Ownable``,
``ERC20Upgradeable``) live under ``lib/`` / ``node_modules`` and are git submodules
a plain clone does not check out. Without them an inherited ``onlyOwner`` reads as
an unknown identifier and an inherited ``_mint`` as an unresolved call -- the tree's
largest source-model gap, and a *data* gap, not a modelling one. Two dependency
managers are handled: ``git submodule`` (``lib/``) and, for a project whose
``remappings.txt`` points into ``node_modules``, the ``package.json`` npm deps.

This runs the target's own pinned ``git submodule update --init`` for the
submodules named in ``.gitmodules`` (with the revision recorded in
``foundry.lock``), read-only, so ``ingest`` / ``model-gaps`` read the **real**
dependency instead of reporting an unresolved import. It never assumes a guard:
the point is to put the actual source on disk. A vendored dependency's own pins
are fetched one level deeper, because its inherited bases live in its own
``lib/`` -- ``lib/v2-foundry/src`` imports
``../lib/openzeppelin-contracts-upgradeable/...``, which a root-level fetch
leaves unresolved.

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


_NPM_REGISTRY = "https://registry.npmjs.org"
_NPM_LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json")


def _run_npm(args: list[str], *, cwd: Path,
             timeout: float = 600) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["npm", *args], cwd=str(cwd), capture_output=True,
        text=True, timeout=timeout, check=False)


def _fetch_npm(
    root: Path, timeout: float,
    npm_runner: Optional[Callable[..., subprocess.CompletedProcess]],
) -> Optional[SubmoduleResult]:
    """Install a project's ``package.json`` deps under ``node_modules``.

    Many Foundry projects keep ``@openzeppelin/*`` (the inherited ``Ownable``,
    ``UUPSUpgradeable``) in ``node_modules`` -- remapped there by
    ``remappings.txt`` -- not in a git submodule, so ``git submodule update`` does
    not fetch them. This runs ``npm ci``/``install`` with ``--ignore-scripts`` (no
    lifecycle script runs -- nothing from the target executes) and forces the
    official registry, so a target ``.npmrc`` cannot redirect it. Read-only with
    respect to the target's own code; it only puts the dependency source on disk.
    """
    if not (root / "package.json").is_file():
        return None
    node_modules = root / "node_modules"
    if node_modules.is_dir() and any(node_modules.iterdir()):
        return SubmoduleResult("node_modules", "present", "already present")
    run = npm_runner or _run_npm
    if npm_runner is None and shutil.which("npm") is None:
        return SubmoduleResult(
            "node_modules", "failed",
            "npm is not installed; run `npm install --ignore-scripts` to resolve "
            "the package.json dependencies' imports")
    subcmd = "ci" if any((root / n).is_file() for n in _NPM_LOCKFILES) else "install"
    args = [subcmd, "--ignore-scripts", "--no-audit", "--no-fund", "--no-save",
            f"--registry={_NPM_REGISTRY}"]
    try:
        proc = run(args, cwd=root, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return SubmoduleResult("node_modules", "failed", f"npm {subcmd}: {exc}")
    if proc.returncode == 0 and node_modules.is_dir() and any(node_modules.iterdir()):
        return SubmoduleResult(
            "node_modules", "fetched", f"npm {subcmd} --ignore-scripts")
    err = (proc.stderr or proc.stdout or f"npm {subcmd} failed").strip()[:300]
    return SubmoduleResult("node_modules", "failed", err)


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


#: How many submodule levels to materialise: the root's own pins, plus the pins
#: of a vendored dependency. A dependency's ``lib/`` is where its own bases live
#: (``lib/v2-foundry`` imports ``../lib/openzeppelin-contracts-upgradeable/...``),
#: and a clone does not check those out either. Deeper than one nested level is
#: not followed -- a vendored tree's vendored tree is not part of the target.
_MAX_DEPTH = 2


def fetch_dependencies(root: str | Path, *, allow_local: bool = False,
                       timeout: float = 600,
                       runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
                       npm_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
                       max_depth: int = _MAX_DEPTH
                       ) -> FetchReport:
    """Materialise every absent pinned submodule under ``root``, https-only.

    Idempotent: a submodule already on disk is ``present`` and is not touched. A
    non-HTTPS URL is ``refused`` with its scheme, never fetched. A vendored
    dependency's own pins are fetched too, one level deep (``max_depth``), because
    its inherited bases live in its own ``lib/``. Returns a report of every
    submodule's outcome so the caller can render or persist it.
    """
    root_path = Path(root).resolve()
    run = runner or _run_git
    results: list[SubmoduleResult] = []
    seen: set[Path] = set()

    def label_for(target: Path) -> str:
        try:
            return str(target.relative_to(root_path))
        except ValueError:
            return str(target)

    def level(base: Path, depth: int) -> None:
        for sub in read_pinned_submodules(base):
            target = base / sub.path
            label = label_for(target)
            try:
                key = target.resolve()
            except OSError:
                key = target
            if key in seen:
                continue
            seen.add(key)
            if target.is_dir() and any(target.iterdir()):
                results.append(SubmoduleResult(label, "present", "already present"))
            else:
                allowed, reason = _url_allowed(sub.url, allow_local)
                if not allowed:
                    results.append(SubmoduleResult(label, "refused", reason))
                    continue
                outcome = _fetch_one(run, base, sub, target, timeout)
                results.append(SubmoduleResult(label, outcome.status, outcome.detail))
            if depth > 1 and (target / ".gitmodules").is_file():
                level(target, depth - 1)

    level(root_path, max_depth)
    npm = _fetch_npm(root_path, timeout, npm_runner)
    if npm is not None:
        results.append(npm)
    return FetchReport(str(root_path), tuple(results))
