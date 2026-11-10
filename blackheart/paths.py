"""Path resolution for BLACKHEART.

Everything resolves through here so the engine works whether it is run from a git
checkout, an installed plugin directory, or a copied tree. No absolute paths are
hardcoded anywhere else.
"""

from __future__ import annotations

import os
from pathlib import Path


def home() -> Path:
    """Return the BLACKHEART root directory.

    Precedence:
      1. BLACKHEART_HOME environment variable
      2. The repository/plugin root inferred from this file's location
    """
    env = os.environ.get("BLACKHEART_HOME")
    if env:
        return Path(env).expanduser().resolve()
    # this file is <root>/blackheart/paths.py
    return Path(__file__).resolve().parent.parent


def sub(name: str) -> Path:
    return home() / name


def registry_dir() -> Path:
    return sub("registry")


def engagements_dir() -> Path:
    return sub("engagements")


def evidence_dir() -> Path:
    return sub("evidence")


def state_dir() -> Path:
    """Runtime state that is not committed (caches, run artifacts)."""
    d = Path(os.environ.get("BLACKHEART_STATE", str(home() / ".blackheart-state")))
    d.mkdir(parents=True, exist_ok=True)
    return d


def engagement_dir(name: str) -> Path:
    d = engagements_dir() / name
    d.mkdir(parents=True, exist_ok=True)
    return d


def ensure_layout() -> None:
    for p in (registry_dir(), engagements_dir(), evidence_dir()):
        p.mkdir(parents=True, exist_ok=True)
