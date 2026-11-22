"""Compile verified source into runtime bytecode, or say why it could not.

This is the compiler half of source binding. It takes the files Sourcify
returned, writes them into a temporary Foundry/solc project, invokes the
installed compiler, and returns the *runtime* bytecode -- the artifact the
chain actually executes. A missing compiler is a named gap, never a clean
build; a compiler that runs but produces nothing is ``INCOMPLETE``.

The default recompiler is deliberately conservative: it compiles every contract
in the bundle and picks the runtime that matches the deployed code (metadata
stripped). When none matches it returns the largest runtime, so
:func:`blackheart.ingest.verified.bind_runtime` reports a real mismatch instead
of hiding it.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from .compile import (
    CompiledArtifact,
    find_compiler,
    parse_forge_artifacts,
    parse_solc_combined_json,
)

STATUSES = ("OK", "NO_COMPILER", "INCOMPLETE")


@dataclass
class SourceCompile:
    status: str
    tool: str = ""
    artifacts: dict[str, CompiledArtifact] = field(default_factory=dict)
    reason: str = ""
    output: str = ""

    @property
    def ok(self) -> bool:
        return self.status == "OK" and bool(self.artifacts)

    def runtimes(self) -> dict[str, bytes]:
        out: dict[str, bytes] = {}
        for name, artifact in self.artifacts.items():
            raw = artifact.runtime_bytecode or artifact.bytecode
            text = raw[2:] if raw.startswith(("0x", "0X")) else raw
            if text:
                try:
                    out[name] = bytes.fromhex(text)
                except ValueError:
                    continue
        return out

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "tool": self.tool,
            "reason": self.reason,
            "artifacts": {k: v.to_dict() for k, v in self.artifacts.items()},
            "runtimes": {k: len(v) for k, v in self.runtimes().items()},
        }


def _write_project(files: dict[str, str], root: Path) -> Path:
    src = root / "src"
    src.mkdir(parents=True, exist_ok=True)
    for path, text in files.items():
        clean = path.replace("\\", "/").lstrip("/")
        if ".." in clean.split("/"):
            clean = Path(clean).name
        target = src / clean
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    (root / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nout = "out"\nlibs = []\n',
        encoding="utf-8",
    )
    return src


def _strip_metadata(code: bytes) -> bytes:
    if len(code) < 4:
        return code
    length = int.from_bytes(code[-2:], "big")
    start = len(code) - 2 - length
    if 0 < start < len(code) - 2 and code[start] in (0xA1, 0xA2, 0xA3, 0xA4):
        return code[:start]
    return code


def _matches(candidate: bytes, deployed: bytes) -> bool:
    return _strip_metadata(candidate) == _strip_metadata(deployed)


def compile_sources(
    files: dict[str, str],
    *,
    compiler: str = "",
    timeout: int = 180,
    runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
) -> SourceCompile:
    """Compile ``files`` and return runtime bytecode per contract."""
    if not files:
        return SourceCompile("INCOMPLETE", reason="no Solidity files to compile")
    requested = compiler.strip()
    is_version = bool(requested) and (
        requested[0].isdigit()
        or (requested.startswith("v") and len(requested) > 1 and requested[1].isdigit())
        or "+commit" in requested)
    if requested and not is_version:
        candidate = Path(requested)
        if candidate.exists():
            tool = "forge" if candidate.name == "forge" else "solc"
            path = str(candidate)
        else:
            from ..engines.solidity.base import resolve_tool
            resolved = resolve_tool(requested)
            if resolved is None:
                return SourceCompile("NO_COMPILER", reason=(
                    f"the requested compiler {requested!r} could not be resolved"))
            tool, path = requested, resolved.binary
    else:
        found = find_compiler()
        if found is None:
            return SourceCompile("NO_COMPILER",
                                 reason="no Solidity compiler (forge/solc) is installed")
        tool, path = found
    root = Path(tempfile.mkdtemp(prefix="blackheart-solc-"))
    try:
        src = _write_project(files, root)
        invoke = runner or subprocess.run
        if tool == "forge":
            cmd = [path, "build", "--json"]
        else:
            sol_files = sorted(str(p) for p in src.rglob("*.sol"))
            cmd = [path, "--combined-json",
                   "abi,bin,bin-runtime,storage-layout,ast",
                   "--allow-paths", str(root), *sol_files]
        try:
            proc = invoke(cmd, cwd=str(root), capture_output=True, text=True,
                          timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return SourceCompile("INCOMPLETE", tool=tool, reason=f"compiler failed: {exc}")
        payload = None
        try:
            payload = json.loads(proc.stdout or "")
        except (ValueError, TypeError):
            pass
        artifacts = (parse_forge_artifacts(payload) if tool == "forge"
                     else parse_solc_combined_json(payload))
        if not artifacts:
            return SourceCompile(
                "INCOMPLETE", tool=tool,
                reason="the compiler produced no parseable artifacts "
                       "(a build failure is not a clean build)",
                output=(proc.stdout or proc.stderr or "")[:2000],
            )
        return SourceCompile("OK", tool=tool, artifacts=artifacts,
                             reason=f"compiled {len(artifacts)} contract(s) with {tool}")
    finally:
        shutil.rmtree(root, ignore_errors=True)


def recompile_runtime(
    files: dict[str, str],
    compiler: str,
    deployed_runtime: bytes,
    *,
    timeout: int = 180,
    runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
) -> bytes:
    """Compile and return the runtime that best matches ``deployed_runtime``.

    Raises ``RuntimeError`` with the compiler's own reason when no artifact was
    produced. A mismatch is returned (the largest runtime) so the caller's
    comparison can report it rather than treating the build as clean.
    """
    outcome = compile_sources(files, compiler=compiler, timeout=timeout, runner=runner)
    if not outcome.ok:
        raise RuntimeError(outcome.reason or outcome.status)
    runtimes = outcome.runtimes()
    if not runtimes:
        raise RuntimeError("the compiler produced no runtime bytecode")
    for code in runtimes.values():
        if _matches(code, deployed_runtime):
            return code
    return max(runtimes.values(), key=len)


def default_recompiler(
    deployed_runtime: bytes,
    *,
    timeout: int = 180,
    runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
) -> Callable[[dict[str, str], str], bytes]:
    """A recompiler callable suitable for ``build_verified_model``."""
    def _recompile(files: dict[str, str], compiler: str) -> bytes:
        return recompile_runtime(files, compiler, deployed_runtime,
                                 timeout=timeout, runner=runner)
    return _recompile
