"""Consent coverage for an MCP tool list.

An MCP server hands a model a tool surface, so the only barrier between "the
model called a tool" and "state changed" is the server's own confirmation gate.
A server that states such a requirement and implements it as a hand-maintained
set of method names drifts: the surface is generated from an SDK, the set is
written by hand, and a money-moving method that is missing from the set is
executed on the first call with no preview.

This module answers one question about a `tools/list` payload -- which
state-changing tools carry no confirmation parameter -- and never guesses: a
tool is state-changing only when its name says so, and a gate is a *boolean*
parameter, because a string argument named ``confirmed`` is not a consent step.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

#: A consent gate is a boolean input whose name is one of these.
CONSENT_PARAM_NAMES = frozenset({"confirm", "confirmed", "approve", "approved", "approval"})

#: Verbs that change state. A tool is classified by the **first** verb token in
#: its method segment (``sub_account__confirm_sub_account_withdrawal`` ->
#: ``confirm_sub_account_withdrawal`` -> ``confirm``), so a read whose name
#: happens to contain one (``get_deposit_address``) is never a write.
WRITE_VERBS = frozenset({
    "create", "apply", "cancel", "modify", "set", "transfer", "between", "close",
    "confirm", "reset", "edit", "delete", "update", "enable", "disable", "add",
    "remove", "bind", "withdraw", "deposit", "submit", "mint", "revoke", "pay",
    "replace", "rename", "register", "unregister", "kill", "liquidate", "settle",
    "refund", "top_up", "topup",
})

#: Verbs that only read. They win when they come first, which is what keeps a
#: history/detail endpoint from being read as a write.
READ_VERBS = frozenset({
    "get", "list", "read", "fetch", "query", "search", "status", "info", "check",
    "estimate", "calculate", "calc", "preview", "history", "describe", "view",
    "show", "validate", "verify", "is", "has", "find", "lookup", "count",
    "export", "download", "resolve",
})

_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_WORD_RE = re.compile(r"[a-z0-9]+")

STATUSES = ("CONSENT_COMPLETE", "CONSENT_GAPS", "NO_TOOLS", "BLOCKED")


def _method_segment(name: str) -> str:
    return name.rsplit("__", 1)[-1]


def _words(text: str) -> str:
    return _SPLIT_RE.sub("_", text)


def is_state_changing(name: str) -> bool:
    """True when the first verb in the tool's own name is a write verb.

    No verb at all is not state-changing: an unclassifiable name is never
    guessed into a lead.
    """
    for word in _WORD_RE.findall(_words(_method_segment(name)).lower()):
        if word in WRITE_VERBS:
            return True
        if word in READ_VERBS:
            return False
    return False


def _properties(schema: Mapping[str, Any] | None) -> Mapping[str, Any]:
    if not isinstance(schema, Mapping):
        return {}
    props = schema.get("properties")
    return props if isinstance(props, Mapping) else {}


def consent_gate(tool: Mapping[str, Any]) -> str | None:
    """Return the boolean consent parameter's name, or None."""
    for prop, spec in _properties(tool.get("inputSchema")).items():
        if str(prop).lower() in CONSENT_PARAM_NAMES and isinstance(spec, Mapping) \
                and str(spec.get("type", "")).lower() == "boolean":
            return str(prop)
    return None


@dataclass(frozen=True)
class ToolConsent:
    name: str
    state_changing: bool
    gate: str | None

    @property
    def ungated(self) -> bool:
        return self.state_changing and self.gate is None

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "state_changing": self.state_changing,
                "gate": self.gate, "ungated": self.ungated}


@dataclass
class ConsentReport:
    tools: list[ToolConsent] = field(default_factory=list)
    #: Where the surface came from: ``file:<path>`` or ``url:<url>``.
    source: str = ""
    #: The study's own status and reasons when the surface was read live, so a
    #: blocked or unreachable study is never rendered as a clean audit.
    notes: list[str] = field(default_factory=list)
    blocked: bool = False

    @property
    def ungated(self) -> list[ToolConsent]:
        return [t for t in self.tools if t.ungated]

    @property
    def status(self) -> str:
        if self.blocked:
            return "BLOCKED"
        if not self.tools:
            return "NO_TOOLS"
        return "CONSENT_GAPS" if self.ungated else "CONSENT_COMPLETE"

    @property
    def exit_code(self) -> int:
        return 0 if self.status == "CONSENT_COMPLETE" else 2

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "source": self.source,
            "notes": list(self.notes),
            "tools": len(self.tools),
            "state_changing": sum(1 for t in self.tools if t.state_changing),
            "ungated": [t.name for t in self.ungated],
            "detail": [t.to_dict() for t in self.tools if t.state_changing],
            "note": "a state-changing tool with no boolean confirmation parameter "
                    "executes on the first call; a lead about the server's design, "
                    "never a finding without a demonstrated impact",
        }


def _tool_list(payload: Any) -> list[Mapping[str, Any]]:
    if isinstance(payload, Mapping):
        for key in ("tools",):
            if isinstance(payload.get(key), list):
                return [t for t in payload[key] if isinstance(t, Mapping)]
        result = payload.get("result")
        if isinstance(result, Mapping):
            return _tool_list(result)
        return []
    if isinstance(payload, list):
        return [t for t in payload if isinstance(t, Mapping)]
    return []


def audit_tools(payload: Any, *, source: str = "") -> ConsentReport:
    """Classify every tool in a `tools/list` payload (result, wrapper or bare list)."""
    report = ConsentReport(source=source)
    for tool in _tool_list(payload):
        name = str(tool.get("name", ""))
        report.tools.append(ToolConsent(name=name, state_changing=is_state_changing(name),
                                        gate=consent_gate(tool)))
    return report


def audit_file(path: str | Path) -> ConsentReport:
    return audit_tools(json.loads(Path(path).read_text(encoding="utf-8")),
                       source=f"file:{path}")


def audit_url(url: str, authorization: Any, *, timeout: float = 10.0) -> ConsentReport:
    """Read a live server's `tools/list` (read-only) and audit what it lists.

    The read goes through `mcp.study`, so it carries the same authorization gate
    and the same promise: no `tools/call`. A refused or unreachable study is
    `BLOCKED`, never "no tools" and never clean.
    """
    from .study import study

    studied = study(url, authorization, timeout=timeout)
    report = audit_tools(studied.tools, source=f"url:{url}")
    report.notes.append(f"study status {studied.status}")
    report.notes.extend(f"study: {reason}" for reason in studied.reasons)
    # A surface nobody could read is not a surface with nothing to gate: only an
    # answered `tools/list` that came back empty is `NO_TOOLS`.
    if studied.status == "BLOCKED" or "tools/list" not in studied.methods:
        report.blocked = True
    return report


def render(report: ConsentReport) -> Iterable[str]:
    yield f"MCP consent: {report.status}"
    if report.source:
        yield f"source: {report.source}"
    yield (f"tools: {len(report.tools)} "
           f"({sum(1 for t in report.tools if t.state_changing)} state-changing)")
    for note in report.notes:
        yield f"  {note}"
    for tool in report.ungated:
        yield f"  UNGATED {tool.name}"
    gated = [t for t in report.tools if t.state_changing and t.gate]
    if gated:
        yield f"gated: {len(gated)} (e.g. {gated[0].name} via {gated[0].gate})"
    yield ("note: no boolean confirmation parameter on a state-changing tool means the "
           "model's first call acts; this is a lead about the server, not a finding")
