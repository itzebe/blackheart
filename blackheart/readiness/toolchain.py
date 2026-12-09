"""Live toolchain readiness.

A registry written by an earlier run is a historical claim. It is not evidence
that a binary exists now. These checks resolve every tool at the moment they
run, so ``doctor`` cannot report a stale ``functional`` record as a ready
installation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Mapping

#: Without these a source mission cannot compile, model or execute anything.
REQUIRED_FOR_SOURCE: tuple[str, ...] = ("forge", "solc", "anvil")

#: The deeper analysis and fuzzing layer. A source mission can start without
#: them, but it cannot claim the full arsenal until they are present.
RECOMMENDED_FOR_FULL_RUN: tuple[str, ...] = (
    "slither",
    "wake",
    "echidna",
    "medusa",
    "halmos",
    "heimdall",
)


@dataclass(frozen=True)
class ToolchainReadiness:
    required: tuple[str, ...]
    present: Mapping[str, str]
    missing: tuple[str, ...]
    recommended_missing: tuple[str, ...] = ()

    @property
    def ready(self) -> bool:
        return not self.missing

    @property
    def full(self) -> bool:
        return self.ready and not self.recommended_missing

    def to_dict(self) -> dict:
        return {
            "ready": self.ready,
            "full": self.full,
            "required": list(self.required),
            "present": dict(self.present),
            "missing": list(self.missing),
            "recommended_missing": list(self.recommended_missing),
        }


def _resolve(tool: str) -> str:
    from ..engines.solidity.base import resolve_tool

    found = resolve_tool(tool)
    return found.binary if found is not None else ""


def check_toolchain(
    required: Iterable[str] = REQUIRED_FOR_SOURCE,
    recommended: Iterable[str] = RECOMMENDED_FOR_FULL_RUN,
) -> ToolchainReadiness:
    """Resolve every named tool now and report exactly what is absent."""
    required = tuple(dict.fromkeys(required))
    recommended = tuple(dict.fromkeys(recommended))
    present: dict[str, str] = {}
    missing: list[str] = []
    for name in required:
        path = _resolve(name)
        if path:
            present[name] = path
        else:
            missing.append(name)
    rec_missing: list[str] = []
    for name in recommended:
        path = _resolve(name)
        if path:
            present[name] = path
        else:
            rec_missing.append(name)
    return ToolchainReadiness(
        required=required,
        present=present,
        missing=tuple(missing),
        recommended_missing=tuple(rec_missing),
    )


__all__ = [
    "REQUIRED_FOR_SOURCE",
    "RECOMMENDED_FOR_FULL_RUN",
    "ToolchainReadiness",
    "check_toolchain",
]
