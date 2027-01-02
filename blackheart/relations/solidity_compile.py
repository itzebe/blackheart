"""Compile a source tree once and keep what a replay needs: ABI and storage layout.

The relation harness reads and writes the target's storage directly, so it needs
the compiler's own slot and byte offset for every variable -- solc decides
packing, struct member offsets, array and mapping encodings, inherited slots and
OZ 5 namespaced storage. It also needs the ABI to pick an overload and to spell a
non-scalar argument. Both come from one ``solc`` standard-JSON compile.

Fail-closed: no compiler is a reason, never a guessed layout.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ContractArtifact:
    name: str
    abi: tuple[dict, ...]
    layout: dict
    path: str = ""

    def functions(self) -> tuple[dict, ...]:
        return tuple(item for item in self.abi if item.get("type") == "function")

    def constructor(self) -> dict | None:
        for item in self.abi:
            if item.get("type") == "constructor":
                return item
        return None


@dataclass(frozen=True)
class CompiledLayout:
    artifacts: dict[str, ContractArtifact] = field(default_factory=dict)
    compiler: str = ""
    reason: str = ""

    @property
    def ok(self) -> bool:
        return bool(self.artifacts)


def _forge_storage_layout(files: dict[str, str], name: str,
                          timeout: int = 120) -> dict:
    """Ask forge for a layout that ``forge build --json`` does not emit.

    ``forge build --json`` omits ``storageLayout``, so on a host whose only
    compiler is forge every Solidity replay was refused for a reason that had
    nothing to do with the code. ``forge inspect`` answers the same question, so
    it is asked -- in a project staged from the sources at hand, because the
    directory a caller hands us is not necessarily a Foundry project.
    """
    import json
    import subprocess
    import tempfile

    from ..engines.solidity.base import resolve_tool

    tool = resolve_tool("forge")
    if tool is None or not files:
        return {}
    with tempfile.TemporaryDirectory() as tmp:
        project = Path(tmp)
        (project / "src").mkdir(parents=True, exist_ok=True)
        for relative, text in files.items():
            target = project / "src" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
        (project / "foundry.toml").write_text(
            '[profile.default]\nsrc = "src"\nout = "out"\n')
        build = subprocess.run([tool.binary, "build"], cwd=str(project),
                               capture_output=True, text=True, timeout=timeout)
        if build.returncode != 0:
            return {}
        try:
            run = subprocess.run([tool.binary, "inspect", name, "storageLayout",
                                  "--json"], cwd=str(project), capture_output=True,
                                 text=True, timeout=timeout)
        except Exception:  # noqa: BLE001 -- no layout is a reason, not a crash
            return {}
        if run.returncode != 0:
            return {}
        text = run.stdout
        start = text.find("{")
        if start < 0:
            return {}
        try:
            parsed = json.loads(text[start:])
        except Exception:  # noqa: BLE001
            return {}
    return parsed if isinstance(parsed, dict) else {}


def compile_layout(files: dict[str, str], root: str, *,
                   timeout: int = 180) -> CompiledLayout:
    """Compile ``files`` (relative to ``root``) and return ABI + storage layout."""
    from ..ingest.solc import compile_sources

    if not files:
        return CompiledLayout(reason="no Solidity files to compile")
    try:
        out = compile_sources(dict(files), project_root=root,
                              entry_files=sorted(files), timeout=timeout)
    except Exception as exc:  # a compiler that cannot run is a reason, not a crash
        return CompiledLayout(reason=f"the compiler could not run: {exc}")
    if out.status != "OK" or not out.artifacts:
        return CompiledLayout(reason=out.reason or "the compiler produced no artifact")
    artifacts: dict[str, ContractArtifact] = {}
    for name, art in out.artifacts.items():
        layout: Any = getattr(art, "storage_layout", {}) or {}
        if not layout:
            layout = _forge_storage_layout(files, name)
        artifacts[name] = ContractArtifact(
            name=name,
            abi=tuple(getattr(art, "abi", ()) or ()),
            layout=dict(layout) if isinstance(layout, dict) else {},
            path=str(getattr(art, "path", "") or ""),
        )
    return CompiledLayout(artifacts=artifacts, compiler=out.compiler_version)
