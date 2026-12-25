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
        artifacts[name] = ContractArtifact(
            name=name,
            abi=tuple(getattr(art, "abi", ()) or ()),
            layout=dict(layout) if isinstance(layout, dict) else {},
            path=str(getattr(art, "path", "") or ""),
        )
    return CompiledLayout(artifacts=artifacts, compiler=out.compiler_version)
