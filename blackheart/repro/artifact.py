"""Proof-carrying reproduction: the exact commands, inputs and environment.

A reproduction is only worth what an independent party can re-run. A transcript
is not a reproduction -- it is a claim that one happened. This module makes the
claim checkable: an artifact records the exact argv (no shell), the digest of
every input file, the environment it ran in, and the verdict it established.
``verify`` re-hashes the inputs, re-checks the environment, re-runs every command
and confirms the expected output, and reports ``REPRODUCED`` only when all of it
still holds.

Three honest outcomes, and nothing between them:

* ``REPRODUCED`` -- the inputs and environment are unchanged and every command
  produced the recorded result;
* ``MISMATCH`` -- something changed: an input digest, the environment, an exit
  code, or the expected output. The artifact says which;
* ``UNAVAILABLE`` -- a command's tool is not installed here, so this host cannot
  check the reproduction. That is not a pass and not a failure.

Commands are argv lists and are run without a shell, so a recorded command can
never become an injection. This is the deterministic-artifact form of a
proof-carrying reproduction; a zero-knowledge proof of execution is a different,
much heavier mechanism and is not claimed here.
"""

from __future__ import annotations

import hashlib
import json
import platform
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

VERSION = 1

REPRODUCED = "REPRODUCED"
MISMATCH = "MISMATCH"
UNAVAILABLE = "UNAVAILABLE"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def environment() -> dict[str, str]:
    """The facts a reproduction depends on, as plain strings."""
    from .. import __version__

    return {
        "python": platform.python_version(),
        "blackheart": __version__,
        "system": platform.system(),
        "machine": platform.machine(),
    }


def environment_hash(env: Optional[dict[str, str]] = None) -> str:
    payload = json.dumps(env or environment(), sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Command:
    """One argv, the exit code it must return, and a string it must print."""

    argv: tuple[str, ...]
    expect: str = ""
    exit_code: int = 0

    def to_dict(self) -> dict:
        return {"argv": list(self.argv), "expect": self.expect,
                "exit_code": self.exit_code}

    @classmethod
    def from_dict(cls, data: dict) -> "Command":
        return cls(tuple(str(a) for a in data.get("argv", ())),
                   str(data.get("expect", "")),
                   int(data.get("exit_code", 0)))


@dataclass(frozen=True)
class Artifact:
    name: str
    verdict: str
    commands: tuple[Command, ...]
    inputs: dict[str, str] = field(default_factory=dict)
    env: dict[str, str] = field(default_factory=dict)
    version: int = VERSION

    def to_dict(self) -> dict:
        return {
            "name": self.name, "verdict": self.verdict, "version": self.version,
            "commands": [c.to_dict() for c in self.commands],
            "inputs": dict(self.inputs), "environment": dict(self.env),
            "environment_hash": environment_hash(self.env),
        }

    def write(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")
        return target

    @classmethod
    def from_dict(cls, data: dict) -> "Artifact":
        return cls(
            name=str(data.get("name", "")), verdict=str(data.get("verdict", "")),
            commands=tuple(Command.from_dict(c) for c in data.get("commands", ())),
            inputs={str(k): str(v) for k, v in (data.get("inputs") or {}).items()},
            env={str(k): str(v) for k, v in (data.get("environment") or {}).items()},
            version=int(data.get("version", VERSION)),
        )

    @classmethod
    def read(cls, path: str | Path) -> "Artifact":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def build_artifact(name: str, verdict: str, commands: list[Command],
                   inputs: list[str | Path]) -> Artifact:
    """Hash the inputs and the environment now, so a later change is visible."""
    digests: dict[str, str] = {}
    for item in inputs:
        path = Path(item)
        if not path.is_file():
            raise FileNotFoundError(f"reproduction input does not exist: {path}")
        digests[str(path)] = _sha256_file(path)
    return Artifact(name=name, verdict=verdict, commands=tuple(commands),
                    inputs=digests, env=environment())


@dataclass(frozen=True)
class ArtifactCheck:
    status: str
    detail: str
    runs: tuple[dict, ...] = ()
    changed: tuple[str, ...] = ()

    @property
    def reproduced(self) -> bool:
        return self.status == REPRODUCED

    def line(self) -> str:
        if self.status == REPRODUCED:
            return (f"REPRODUCED -- {len(self.runs)} command(s) re-ran with the "
                    f"recorded result; inputs and environment unchanged")
        if self.status == UNAVAILABLE:
            return f"UNAVAILABLE -- {self.detail}"
        return f"MISMATCH -- {self.detail}"

    def to_dict(self) -> dict:
        return {"status": self.status, "detail": self.detail,
                "runs": list(self.runs), "changed": list(self.changed)}


def verify(artifact: Artifact, *, cwd: Optional[str | Path] = None,
           timeout: int = 300) -> ArtifactCheck:
    """Re-check the environment, the inputs, and every command's result."""
    changed: list[str] = []
    current_env = environment()
    for key, value in artifact.env.items():
        if current_env.get(key) != value:
            changed.append(f"environment:{key} {value} -> {current_env.get(key)}")
    for path, digest in artifact.inputs.items():
        file = Path(path)
        if not file.is_file():
            changed.append(f"input missing: {path}")
        elif _sha256_file(file) != digest:
            changed.append(f"input changed: {path}")
    if changed:
        return ArtifactCheck(MISMATCH,
                             "the artifact's inputs or environment changed",
                             changed=tuple(changed))
    runs: list[dict] = []
    for command in artifact.commands:
        if not command.argv:
            return ArtifactCheck(MISMATCH, "an empty command cannot be re-run")
        if shutil.which(command.argv[0]) is None and not Path(command.argv[0]).is_file():
            return ArtifactCheck(
                UNAVAILABLE, f"{command.argv[0]!r} is not installed here; this "
                             f"host cannot check the reproduction", runs=tuple(runs))
        try:
            result = subprocess.run(list(command.argv), cwd=cwd, text=True,
                                    capture_output=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ArtifactCheck(MISMATCH, f"command could not run: {exc}",
                                 runs=tuple(runs))
        output = result.stdout + result.stderr
        runs.append({"argv": list(command.argv), "exit_code": result.returncode,
                     "output": output[-2000:]})
        if result.returncode != command.exit_code:
            return ArtifactCheck(
                MISMATCH, f"{' '.join(command.argv)} exited {result.returncode}, "
                          f"recorded {command.exit_code}", runs=tuple(runs))
        if command.expect and command.expect not in output:
            return ArtifactCheck(
                MISMATCH, f"{' '.join(command.argv)} did not print "
                          f"{command.expect!r}", runs=tuple(runs))
    return ArtifactCheck(REPRODUCED, "every command reproduced its result",
                         runs=tuple(runs))
