"""How a selected tool is actually run.

The loop never shells out to an arbitrary command. An executor is a mapping from
a *registered* tool name to a handler, and a tool with no handler is
``UNAVAILABLE`` -- never a silent success. That keeps the loop honest: it can
only do what an executor explicitly implements, and the default executor
implements only read-only introspection, so a deterministic run is safe by
construction.

``Executor.calls`` is the invocation ledger the safety tests assert on: a refused
action must leave it empty, not merely print an error.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, Protocol

from .tools import ToolSpec


@dataclass
class ToolResult:
    """What one tool run produced, and whether it asked the loop to stop."""

    ok: bool
    output: str = ""
    error: str = ""
    stop: str = ""

    def text(self) -> str:
        if self.output:
            return self.output
        return self.error


class Executor(Protocol):
    """A thing that runs a registered tool."""

    calls: list[tuple[str, dict[str, Any]]]

    def run(self, spec: ToolSpec, args: dict[str, Any]) -> ToolResult: ...


def _coerce(value: ToolResult | str | None) -> ToolResult:
    if isinstance(value, ToolResult):
        return value
    if value is None:
        return ToolResult(False, error="UNAVAILABLE: handler returned nothing")
    return ToolResult(True, output=str(value))


@dataclass
class FunctionExecutor:
    """Dispatch to explicit Python handlers, one per tool name."""

    handlers: dict[str, Callable[[dict[str, Any]], ToolResult | str]]
    calls: list[tuple[str, dict[str, Any]]] = field(default_factory=list)

    def run(self, spec: ToolSpec, args: dict[str, Any]) -> ToolResult:
        self.calls.append((spec.name, dict(args)))
        handler = self.handlers.get(spec.name)
        if handler is None:
            return ToolResult(
                False,
                error=f"UNAVAILABLE: no handler registered for '{spec.name}'",
            )
        return _coerce(handler(args))


@dataclass
class ScriptedExecutor:
    """Return canned results, for a deterministic run or a test."""

    results: dict[str, ToolResult | str] = field(default_factory=dict)
    calls: list[tuple[str, dict[str, Any]]] = field(default_factory=list)

    def run(self, spec: ToolSpec, args: dict[str, Any]) -> ToolResult:
        self.calls.append((spec.name, dict(args)))
        if spec.name not in self.results:
            return ToolResult(
                False, error=f"UNAVAILABLE: no scripted result for '{spec.name}'"
            )
        return _coerce(self.results[spec.name])


# --------------------------------------------------------------------------- #
# The default, read-only executor
# --------------------------------------------------------------------------- #

def _handle_version(_args: dict[str, Any]) -> ToolResult:
    from .. import __version__

    return ToolResult(True, output=f"blackheart {__version__}")


def _handle_limits(_args: dict[str, Any]) -> ToolResult:
    from ..limits import GATES

    return ToolResult(True, output="miss-gates: " + ", ".join(GATES))


def _handle_taxonomy(_args: dict[str, Any]) -> ToolResult:
    from ..taxonomy import counts

    return ToolResult(True, output=json.dumps(counts(), sort_keys=True))


def _handle_languages(_args: dict[str, Any]) -> ToolResult:
    from collections import Counter

    from ..languages import REGISTRY

    tiers = Counter(v.tier for v in REGISTRY.values())
    return ToolResult(True, output=json.dumps(dict(sorted(tiers.items()))))


def _handle_capability(_args: dict[str, Any]) -> ToolResult:
    from ..capability import as_dict

    payload = as_dict()
    summary = {
        "can_find_payable_bug_unaided": payload.get("can_find_payable_bug_unaided"),
        "capabilities": len(payload.get("capabilities") or []),
        "diagnosis": len(payload.get("diagnosis") or []),
    }
    return ToolResult(True, output=json.dumps(summary, sort_keys=True))


def _handle_doctrine(_args: dict[str, Any]) -> ToolResult:
    from ..doctrine import doctrine_dict

    payload = doctrine_dict()
    phases = payload.get("lifecycle") or payload.get("phases") or []
    return ToolResult(True, output=f"doctrine keys: {', '.join(sorted(payload))}; "
                                   f"lifecycle phases: {len(phases)}")


def _handle_mindset(_args: dict[str, Any]) -> ToolResult:
    from ..mindset import PERSONA_TAGLINE

    return ToolResult(True, output=PERSONA_TAGLINE)


#: Read-only introspection only. Every other command is ``UNAVAILABLE`` from the
#: default executor, so a scripted or model-driven run cannot reach a live target
#: by accident.
DEFAULT_HANDLERS: dict[str, Callable[[dict[str, Any]], ToolResult | str]] = {
    "version": _handle_version,
    "limits": _handle_limits,
    "taxonomy": _handle_taxonomy,
    "languages": _handle_languages,
    "capability": _handle_capability,
    "doctrine": _handle_doctrine,
    "mindset": _handle_mindset,
}


def default_executor(
    handlers: Optional[dict[str, Callable[[dict[str, Any]], ToolResult | str]]] = None,
) -> FunctionExecutor:
    """A read-only executor: the loop's safe default."""
    merged: dict[str, Callable[[dict[str, Any]], ToolResult | str]] = dict(DEFAULT_HANDLERS)
    if handlers:
        merged.update(handlers)
    return FunctionExecutor(merged)


__all__ = [
    "DEFAULT_HANDLERS",
    "Executor",
    "FunctionExecutor",
    "ScriptedExecutor",
    "ToolResult",
    "default_executor",
]
