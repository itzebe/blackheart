"""Project-level intelligence configuration (keyless).

BLACKHEART's external-intelligence providers need no API key, so there is no
credential to distribute. Two files remain useful, both optional:

  * ``.openhands/intelligence.env.example`` -- the optional knobs: a GitHub token
    (raises the keyless rate limit) and the Stack Exchange site.
  * ``.openhands/intelligence.json`` -- read by :class:`ProviderRegistry`; it may
    disable a built-in provider only with an explicit, non-empty reason, so a
    project cannot silently remove the capability.

Credential *values* are read from the runtime environment (or the host's secret
store); nothing here reads, writes, or logs a value.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

#: The project config filename the registry reads (relative to the project root).
PROJECT_CONFIG_NAME = os.path.join(".openhands", "intelligence.json")

#: The env template written for the operator.
ENV_EXAMPLE_NAME = os.path.join(".openhands", "intelligence.env.example")

_ENV_EXAMPLE = """\
# BLACKHEART external intelligence -- optional knobs (no secrets required).
#
# Every provider is keyless. The defaults work with no configuration:
#   github, nvd, stackexchange, hackernews, duckduckgo, wikipedia
#
# Optional: a GitHub token only raises the anonymous rate limit.
#   export GITHUB_TOKEN=...
#
# Optional: choose the Stack Exchange site (default: stackoverflow).
#   export BLACKHEART_STACKEXCHANGE_SITE=security
#
# Verify:  blackheart intel providers --probe
# Setup:   blackheart intel setup
"""


@dataclass
class BootstrapResult:
    root: str
    env_example_path: str
    env_example_written: bool
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "root": self.root, "env_example_path": self.env_example_path,
            "env_example_written": self.env_example_written,
            "notes": self.notes,
        }


def bootstrap_project(root: str | os.PathLike, *, force: bool = False) -> BootstrapResult:
    """Write the optional intelligence env template into ``root/.openhands``.

    Idempotent. ``force`` overwrites an existing template. No MCP server and no
    credential is written: the providers are keyless.
    """
    root_path = Path(root).resolve()
    openhands = root_path / ".openhands"
    openhands.mkdir(parents=True, exist_ok=True)
    env_path = root_path / ENV_EXAMPLE_NAME

    notes: list[str] = []
    env_written = False
    if not env_path.exists() or force:
        env_path.write_text(_ENV_EXAMPLE, encoding="utf-8")
        env_written = True
    else:
        notes.append("intelligence.env.example already present; left unchanged")

    return BootstrapResult(
        root=str(root_path), env_example_path=str(env_path),
        env_example_written=env_written, notes=notes,
    )


def load_project_config(root: str | os.PathLike) -> dict:
    """Read a project's intelligence config, if present.

    Returns an empty dict when there is no config. The shape is::

        {"disable": {"<name>": "<reason>"}}

    A ``disable`` entry without a non-empty reason is dropped (it is not an
    explicit decision), so a project cannot accidentally disable the global
    capability by writing a bare name.
    """
    path = Path(root) / PROJECT_CONFIG_NAME
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    disable = raw.get("disable")
    if isinstance(disable, dict):
        raw["disable"] = {k: v for k, v in disable.items()
                          if isinstance(v, str) and v.strip()}
    elif disable is not None:
        raw.pop("disable", None)
    return raw
