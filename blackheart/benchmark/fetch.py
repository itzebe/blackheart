"""Materialise a case's source tree, pinned, without touching the repository.

A fetched case is a partial clone at an exact commit: ``--filter=blob:none``
keeps the transfer small and the sparse patterns keep the checkout to the files
the case needs. Everything lands in the git-ignored ``vendor/`` directory, so the
repository never redistributes a third-party tree and the licence of each case's
source stays with its owner.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from .corpus import Case

#: Marks a checkout as complete for a given commit, so a re-run is a no-op.
MARKER = ".blackheart-commit"


def _git(*args: str, cwd: Path | None = None, timeout: int = 900) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd) if cwd else None,
                          capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed ({proc.returncode}): "
            f"{(proc.stderr or proc.stdout).strip()[:600]}")
    return proc.stdout


def scan_root(case: Case, checkout: Path) -> Path:
    """The directory the analyser should scan for a materialised case."""
    return checkout / case.subdir if case.subdir else checkout


def fetch_case(case: Case, root: str | Path) -> Path:
    """Return the source directory for ``case``, fetching it if needed."""
    root = Path(root)
    if case.source:
        path = (root / case.source).resolve()
        if not path.exists():
            raise FileNotFoundError(f"{case.id}: no source at {path}")
        return path

    checkout = root / "vendor" / case.id
    marker = checkout / MARKER
    if marker.is_file() and marker.read_text(encoding="utf-8").strip() == case.commit:
        return scan_root(case, checkout)

    shutil.rmtree(checkout, ignore_errors=True)
    checkout.mkdir(parents=True)
    _git("init", "-q", cwd=checkout)
    _git("remote", "add", "origin", case.repo, cwd=checkout)
    _git("config", "core.sparseCheckout", "true", cwd=checkout)
    _git("config", "advice.detachedHead", "false", cwd=checkout)
    sparse = checkout / ".git" / "info" / "sparse-checkout"
    sparse.parent.mkdir(parents=True, exist_ok=True)
    sparse.write_text("\n".join(case.paths or ["/*"]) + "\n", encoding="utf-8")
    try:
        _git("fetch", "-q", "--depth", "1", "--filter=blob:none",
             "origin", case.commit, cwd=checkout)
    except RuntimeError:
        # Some hosts refuse a fetch by object id; a shallow clone of the default
        # branch plus a checkout of the pinned commit is the portable fallback.
        _git("fetch", "-q", "--depth", "200", "origin", cwd=checkout)
    _git("checkout", "-q", case.commit, cwd=checkout)
    marker.write_text(case.commit, encoding="utf-8")
    return scan_root(case, checkout)
