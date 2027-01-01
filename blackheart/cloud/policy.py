"""Repository policy: where does a chat's work run?

A chat started in a repository runs its work where that repository says. The
declaration is one file, ``.blackheart/cloud.json``, found by walking up from the
working directory:

    {"machine": "jonathan", "require": "when_credentialed"}

``require`` is one of:

  * ``"when_credentialed"`` (the default when the file exists) -- the machine is
    mandatory whenever an InstaBox credential is present. A chat has the
    credential injected; CI does not, so the same declaration makes a chat run on
    the machine and leaves CI credential-free and local.
  * ``true`` -- mandatory always. A host with no credential is then refused
    rather than quietly running locally, which is the point of saying it.
  * ``false`` -- the declaration exists only to name a machine.

``BLACKHEART_REQUIRE_CLOUD=1|0`` overrides the file either way, and
``BLACKHEART_ALLOW_LOCAL=1`` is the operator's word for one local run: the
declaration is a default, not a cage, but silence is never local.

This module answers three questions and holds no client:

  * :func:`cloud_required` -- is the machine mandatory?
  * :func:`cloud_machine_default` -- which machine, when nothing names one?
  * :func:`require_cloud_execution` -- may this heavy command run *here*, or must
    it run inside ``blackheart cloud session`` (which sets
    ``BLACKHEART_CLOUD_SESSION=1`` on the machine, so a nested run is not refused
    again)?
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional

from . import CREDENTIAL_ENV

#: The declaration, at the repository root. Two spellings: the dot-directory
#: form is what a workspace without a state directory uses, and the flat form is
#: what this repository uses (``.blackheart/`` is its git-ignored state dir).
POLICY_FILES = (".blackheart/cloud.json", ".blackheart-cloud.json")
POLICY_FILE = POLICY_FILES[0]
#: Set on the machine by ``blackheart cloud session``: this process *is* the
#: remote run, so the local-work guard must not fire again.
ENV_SESSION = "BLACKHEART_CLOUD_SESSION"
#: The operator's word for one local run, overriding a mandatory declaration.
ENV_ALLOW_LOCAL = "BLACKHEART_ALLOW_LOCAL"
#: Overrides the declaration in either direction (``1`` / ``0``).
ENV_REQUIRE = "BLACKHEART_REQUIRE_CLOUD"
#: ``0`` stops the local-work gate from bringing the machine up. The refusal
#: stands either way: this switch decides whether the box is started for you,
#: never whether the work may run here.
ENV_START_BEFORE_WORK = "BLACKHEART_START_BEFORE_WORK"
#: ``off`` ignores any declaration. The suite sets it: a test must not inherit
#: the repository's machine, exactly as it must not inherit the operator's shell.
ENV_POLICY = "BLACKHEART_CLOUD_POLICY"
ENV_MACHINE = "BLACKHEART_CLOUD_MACHINE"

_TRUE = ("1", "true", "yes", "on")
_FALSE = ("0", "false", "no", "off")

#: Commands that do the research work, and so must run where the repository says.
#: Cheap inspection (``doctor``, ``coverage``, ``ground``, ``scan``) stays local:
#: it is what a machine checks itself with.
HEAVY_COMMANDS = (
    "pipeline",
    "mission",
    "hunt",
    "campaign",
    "drive",
    "driver",
    "crew",
    "solve",
    "recruit",
    "autonomy",
    "fuzz",
    "loop",
)


def _flag(raw: Optional[str]) -> Optional[bool]:
    value = (raw or "").strip().lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    return None


def find_policy_file(start: Optional[Path] = None) -> Optional[Path]:
    """The nearest ``.blackheart/cloud.json`` at or above ``start``."""
    here = Path(start or Path.cwd()).resolve()
    for directory in (here, *here.parents):
        for name in POLICY_FILES:
            candidate = directory / name
            if candidate.is_file():
                return candidate
    return None


@dataclass
class RepoCloudPolicy:
    """What a repository declares about running its work on the machine."""

    #: The machine to use when nothing else names one.
    machine: str = ""
    #: ``"when_credentialed"`` / ``"always"`` / ``"never"``.
    require: str = "when_credentialed"
    #: The declaration file this came from ("" when there is none).
    source: str = ""
    #: A declaration that could not be read, reported rather than hidden. The
    #: effective requirement stays ``when_credentialed`` so a typo cannot make a
    #: chat run locally and cannot block a credential-free CI.
    error: str = ""
    raw: dict = field(default_factory=dict)

    @property
    def declared(self) -> bool:
        return bool(self.source)

    def to_dict(self) -> dict:
        return {
            "declared": self.declared,
            "source": self.source,
            "machine": self.machine,
            "require": self.require,
            "error": self.error,
        }


def load_policy(
    start: Optional[Path] = None,
    env: Optional[Mapping[str, str]] = None,
) -> RepoCloudPolicy:
    """Read the repository's declaration; a broken one is reported, not obeyed."""
    env = env if env is not None else os.environ
    if (env.get(ENV_POLICY) or "").strip().lower() in _FALSE + ("none", "ignore"):
        return RepoCloudPolicy()
    path = find_policy_file(start)
    if path is None:
        return RepoCloudPolicy()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return RepoCloudPolicy(source=str(path), error=f"unreadable: {exc}")
    if not isinstance(raw, dict):
        return RepoCloudPolicy(
            source=str(path), error="not a JSON object",
        )
    require_raw: Any = raw.get("require", "when_credentialed")
    if require_raw is True:
        require = "always"
    elif require_raw is False:
        require = "never"
    elif isinstance(require_raw, str) and require_raw.strip().lower() in (
        "when_credentialed", "always", "never",
    ):
        require = require_raw.strip().lower()
    else:
        return RepoCloudPolicy(
            source=str(path),
            error=f'require must be true, false or "when_credentialed", got {require_raw!r}',
            raw=raw,
        )
    machine = raw.get("machine")
    return RepoCloudPolicy(
        machine=machine.strip() if isinstance(machine, str) else "",
        require=require,
        source=str(path),
        raw=raw,
    )


def cloud_required(
    env: Optional[Mapping[str, str]] = None,
    start: Optional[Path] = None,
) -> bool:
    """Is the machine mandatory for this tree?

    The environment wins when it says anything at all; otherwise the
    repository's declaration decides, and ``when_credentialed`` means exactly
    what it says.
    """
    env = env if env is not None else os.environ
    explicit = _flag(env.get(ENV_REQUIRE))
    if explicit is not None:
        return explicit
    policy = load_policy(start, env)
    if not policy.declared:
        return False
    if policy.require == "always":
        return True
    if policy.require == "never":
        return False
    return bool((env.get(CREDENTIAL_ENV) or "").strip())


def cloud_machine_default(
    env: Optional[Mapping[str, str]] = None,
    start: Optional[Path] = None,
) -> Optional[str]:
    """The machine the repository names, unless the environment names one."""
    env = env if env is not None else os.environ
    explicit = (env.get(ENV_MACHINE) or "").strip()
    if explicit:
        return explicit
    return load_policy(start, env).machine or None


def start_before_work(env: Optional[Mapping[str, str]] = None) -> bool:
    """May the local-work gate bring the machine up? On, unless switched off.

    The repository declares that its work runs on the machine, so the machine is
    made ready at the moment work is attempted rather than at a second command
    the operator has to remember. Starting costs machine time, which is why the
    switch exists -- but the switch never widens where the work may run.
    """
    env = env if env is not None else os.environ
    return _flag(env.get(ENV_START_BEFORE_WORK)) is not False


def in_cloud_session(env: Optional[Mapping[str, str]] = None) -> bool:
    env = env if env is not None else os.environ
    return _flag(env.get(ENV_SESSION)) is True


def require_cloud_execution(
    command: str,
    env: Optional[Mapping[str, str]] = None,
    start: Optional[Path] = None,
) -> Optional[str]:
    """The refusal for a heavy command that must not run here, or ``None``.

    Returning a message rather than raising keeps the caller's own exit code and
    output conventions; the message is the whole remedy, in the repository's
    voice: name the command to run instead, and the one flag that says
    "I mean it, locally".
    """
    env = env if env is not None else os.environ
    if not cloud_required(env, start):
        return None
    if in_cloud_session(env):
        return None
    if _flag(env.get(ENV_ALLOW_LOCAL)) is True:
        return None
    policy = load_policy(start, env)
    where = f" ({policy.source})" if policy.declared else ""
    return (
        f"cloud: this repository runs its work on the InstaBox machine{where}, "
        f"so 'blackheart {command}' does not run here.\n"
        f"  run it there:  blackheart cloud session -- python3 -m blackheart {command} ...\n"
        f"  or say so:     BLACKHEART_ALLOW_LOCAL=1 blackheart {command} ..."
    )


__all__ = [
    "HEAVY_COMMANDS",
    "ENV_ALLOW_LOCAL",
    "ENV_MACHINE",
    "ENV_POLICY",
    "ENV_REQUIRE",
    "ENV_SESSION",
    "ENV_START_BEFORE_WORK",
    "POLICY_FILE",
    "POLICY_FILES",
    "RepoCloudPolicy",
    "cloud_machine_default",
    "cloud_required",
    "find_policy_file",
    "in_cloud_session",
    "load_policy",
    "require_cloud_execution",
    "start_before_work",
]
