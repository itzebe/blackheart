"""The autonomous toolchain builder: plan, install, verify, record, roll back.

The gap analysis names what is missing. This module acts on it -- and does so in
a way an operator can audit and undo:

* **snapshot before** -- the files under BLACKHEART's own install root
  (``~/.blackheart``) are listed before anything runs, so a rollback can remove
  exactly what this build created and nothing that was already there;
* **install through the repository's own recipes** -- it calls
  :func:`blackheart.toolchain.autoprovision.provision`, which only ever runs a
  pinned installer or an official package manager, never a raw ``curl | bash``.
  A ``manual`` tool is reported with its docs and never run;
* **re-plan after** -- success is re-resolution, never an exit code: a tool that
  the resolver still cannot find is reported failed even if the installer exited
  zero;
* **record a manifest** -- a versioned JSON manifest (tree digest, languages,
  tools with their pinned commands and docs, what was installed, what failed, and
  the rollback set) so a later engagement can reuse the exact environment;
* **reuse** -- a manifest whose tree digest matches and whose tools still resolve
  is reused without reinstalling anything;
* **roll back** -- :meth:`ToolchainBuilder.rollback` removes the files this build
  added under the install root, and says what it could not undo (a tool installed
  outside BLACKHEART's root, e.g. by ``cargo``/``go``, is recorded, not deleted).

Nothing here executes a target or touches a network service; it provisions
analysis tooling, which is the "acquire the tools" half of a mission.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from ..models import utcnow
from .gaps import GapReport, analyse_gaps
from .discovery import TechnologyReport

__all__ = ["ToolchainBuild", "ToolchainBuilder", "default_install_root"]

#: BLACKHEART's own install root. Rollback is restricted to files under it.
_INSTALL_ROOT = Path.home() / ".blackheart"


def default_install_root() -> Path:
    return _INSTALL_ROOT


def _digest_tree(root: Path, limit: int = 8000) -> str:
    """A content-addressed identity of the tree's *shape*, for manifest reuse.

    It hashes relative paths, sizes and the bytes of build manifests (not every
    source file), which is enough to tell one engagement's environment from
    another without reading a large tree twice.
    """
    digest = hashlib.sha256()
    count = 0
    manifest_names = {
        "foundry.toml", "Cargo.toml", "Anchor.toml", "Move.toml", "Scarb.toml",
        "go.mod", "package.json", "pyproject.toml", "requirements.txt",
        "hardhat.config.ts", "hardhat.config.js",
    }
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            path = Path(dirpath) / name
            rel = str(path.relative_to(root))
            try:
                size = path.stat().st_size
            except OSError:
                continue
            digest.update(f"{rel}\0{size}\n".encode())
            if name in manifest_names:
                try:
                    digest.update(path.read_bytes()[:100_000])
                except OSError:
                    pass
            count += 1
            if count >= limit:
                break
        if count >= limit:
            break
    return digest.hexdigest()


def _snapshot(root: Path) -> set[str]:
    if not root.is_dir():
        return set()
    out: set[str] = set()
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            out.add(str(Path(dirpath) / name))
    return out


@dataclass
class ToolchainBuild:
    source: str
    tree_digest: str
    status: str = "BLOCKED"        # READY | PARTIAL | BLOCKED | REUSED
    install: bool = False
    reused: bool = False
    installed: list[str] = field(default_factory=list)
    failed: list[dict] = field(default_factory=list)
    manual: list[dict] = field(default_factory=list)
    remaining: list[dict] = field(default_factory=list)
    languages: list[str] = field(default_factory=list)
    compile: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    manifest_path: str = ""
    created_at: str = field(default_factory=utcnow)

    @property
    def executable(self) -> bool:
        """True when nothing blocking is left after the build."""
        return self.status in ("READY", "REUSED") and not self.remaining

    def to_dict(self) -> dict:
        return {
            "source": self.source, "tree_digest": self.tree_digest,
            "status": self.status, "install": self.install, "reused": self.reused,
            "executable": self.executable, "installed": list(self.installed),
            "failed": list(self.failed), "manual": list(self.manual),
            "remaining": list(self.remaining), "languages": list(self.languages),
            "compile": list(self.compile), "notes": list(self.notes),
            "manifest_path": self.manifest_path, "created_at": self.created_at,
        }

    def render(self) -> str:
        head = f"toolchain: {self.status}" + (" (reused)" if self.reused else "")
        lines = [head]
        if self.installed:
            lines.append("  installed: " + ", ".join(self.installed))
        if self.remaining:
            lines.append("  remaining: " + ", ".join(
                str(r.get("tool") or r.get("capability")) for r in self.remaining))
        if self.manual:
            lines.append("  manual: " + ", ".join(
                str(m.get("tool") or m.get("capability")) for m in self.manual))
        for note in self.notes:
            lines.append(f"  note: {note}")
        return "\n".join(lines)


class ToolchainBuilder:
    """Plan, install and record the toolchain one engagement needs."""

    def __init__(self, *, store_root: str | os.PathLike[str] | None = None,
                 install_root: Optional[Path] = None) -> None:
        self.store_root = Path(store_root).expanduser() if store_root else (
            Path.home() / ".blackheart" / "universal")
        self.install_root = install_root or default_install_root()

    # ------------------------------------------------------------------ #

    def manifest_dir(self) -> Path:
        d = self.store_root / "toolchains"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def find_manifest(self, tree_digest: str) -> Optional[dict]:
        path = self.manifest_dir() / f"{tree_digest[:16]}.json"
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    # ------------------------------------------------------------------ #

    def build(self, report: TechnologyReport, gaps: GapReport, *,
              install: bool = False,
              allow_repo_installer: bool = False,
              runner: Optional[Callable[[str], int]] = None,
              resolver: Optional[Callable[[str], bool]] = None) -> ToolchainBuild:
        from ..toolchain.autoprovision import provision

        digest = _digest_tree(Path(report.root))
        build = ToolchainBuild(source=report.root, tree_digest=digest,
                               install=install, languages=list(report.confirmed))

        cached = self.find_manifest(digest)
        if cached and self._manifest_valid(cached, resolver):
            build.status = "REUSED"
            build.reused = True
            build.installed = list(cached.get("installed", []))
            build.manual = list(cached.get("manual", []))
            build.compile = list(cached.get("compile", []))
            build.manifest_path = str(self.manifest_dir() / f"{digest[:16]}.json")
            build.notes.append("reused a validated manifest for this tree; no "
                               "dependency was reinstalled")
            return build

        before = _snapshot(self.install_root)
        result = provision(report.root, install=install, runner=runner,
                           resolver=resolver,
                           allow_repo_installer=allow_repo_installer)
        after = _snapshot(self.install_root)
        added = sorted(after - before)

        build.installed = list(result.get("installed", []))
        build.failed = list(result.get("failed", []))
        build.manual = list(result.get("manual", []))
        build.remaining = list(result.get("remaining", []))
        build.compile = list(result.get("compile", []))
        build.notes = list(result.get("notes", []))
        # Success is re-resolution: after an install, ask the environment again
        # rather than trusting the pre-install plan (or the exit code).
        fresh = analyse_gaps(report) if install else gaps
        if result.get("status") == "BLOCKED":
            build.status = "BLOCKED"
        elif build.remaining or fresh.blocking:
            # The planner only knows registered tools; the gap analysis also
            # knows what the *environment* needs. A tree the planner has no
            # recipe for is never READY just because it planned nothing.
            build.status = "PARTIAL" if build.installed else "BLOCKED"
            if fresh.blocking and not build.remaining:
                build.notes.append(
                    "the environment still needs: "
                    + ", ".join(g.tool for g in fresh.blocking))
        else:
            build.status = "READY"

        # A tool the descriptor needs that the language planner never saw is a
        # manual/registered gap: carry it into `manual` so it is never silent.
        planned = {str(m.get("tool", "")).casefold() for m in build.manual}
        for gap in fresh.manual:
            if gap.tool.casefold() in planned:
                continue
            build.manual.append({"tool": gap.tool, "status": gap.status,
                                 "command": gap.command, "docs": gap.docs,
                                 "note": gap.note})

        manifest = {
            "version": 1,
            "source": report.root,
            "tree_digest": digest,
            "created_at": utcnow(),
            "status": build.status,
            "languages": build.languages,
            "ecosystem": report.ecosystem,
            "vm": report.vm,
            "tools": [g.to_dict() for g in fresh.gaps],
            "installed": build.installed,
            "failed": build.failed,
            "manual": build.manual,
            "compile": build.compile,
            "rollback": {"root": str(self.install_root), "files": added},
        }
        path = self.manifest_dir() / f"{digest[:16]}.json"
        path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
        build.manifest_path = str(path)
        if added:
            build.notes.append(f"rollback set: {len(added)} file(s) under "
                               f"{self.install_root} (see the manifest)")
        return build

    # ------------------------------------------------------------------ #

    def _manifest_valid(self, manifest: dict,
                        resolver: Optional[Callable[[str], bool]]) -> bool:
        from ..engines.solidity.base import resolve_tool
        resolve = resolver or (lambda b: resolve_tool(b) is not None)
        from ..toolchain.provision import PROVISION_SPECS
        for tool in manifest.get("installed", []):
            spec = PROVISION_SPECS.get(str(tool).casefold())
            if spec is None or not spec.binaries:
                continue
            if not any(resolve(b) for b in spec.binaries):
                return False
        return True

    # ------------------------------------------------------------------ #

    def rollback(self, manifest_path: str | os.PathLike[str]) -> dict:
        """Remove the files this build added under the install root.

        Only files inside the recorded root are touched, and only those that were
        absent before the build. A directory is never removed recursively, so a
        shared venv root survives. Tools installed outside the root are reported
        as not undone rather than deleted.
        """
        path = Path(manifest_path)
        manifest = json.loads(path.read_text(encoding="utf-8"))
        root = Path(manifest.get("rollback", {}).get("root", str(self.install_root)))
        removed: list[str] = []
        refused: list[str] = []
        for raw in manifest.get("rollback", {}).get("files", []):
            target = Path(raw)
            try:
                target.relative_to(root)
            except ValueError:
                refused.append(str(target))
                continue
            try:
                if target.is_file():
                    target.unlink()
                    removed.append(str(target))
            except OSError as exc:
                refused.append(f"{target} ({exc})")
        return {"removed": removed, "not_removed": refused,
                "installed_tools_not_removed": list(manifest.get("installed", [])),
                "note": ("tools installed outside the BLACKHEART root (for example "
                         "by cargo or go) are recorded, not deleted")}
