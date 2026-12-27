"""Where the next action comes from.

Two proposers share one contract: given the belief state and the registered
tools, return an :class:`Action` or ``None`` (done). The *scripted* proposer
replays a fixed plan, which makes a run deterministic and testable with no
provider. The *model* proposer asks a configured router for one JSON action and
parses it strictly; a malformed or unparsable answer is ``None`` with a reason,
never a guess.

The model is a chooser, not an authority. It may pick a tool from the list and
fill its arguments; the loop's guard then decides whether that action is allowed.
A model reply that names an unregistered tool is still refused by the guard, and
the tool output it reads is framed as untrusted data (see
:func:`blackheart.untrusted.frame_untrusted`), so an injected instruction cannot
become an action.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional, Protocol

from ..untrusted import frame_untrusted
from .state import Belief
from .tools import ToolSpec


@dataclass(frozen=True)
class Action:
    """One proposed tool call."""

    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    why: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"tool": self.tool, "args": self.args, "why": self.why}


class Proposer(Protocol):
    """Something that can propose the next action, or ``None`` when done."""

    def propose(self, belief: Belief, tools: list[ToolSpec]) -> Optional[Action]: ...


@dataclass
class ScriptedProposer:
    """Replay a fixed list of actions, then stop."""

    actions: list[Action]
    index: int = 0

    @classmethod
    def from_dicts(cls, items: Iterable[dict[str, Any]]) -> "ScriptedProposer":
        return cls([
            Action(
                tool=str(item.get("tool", "")),
                args=dict(item.get("args") or {}),
                why=str(item.get("why", "")),
            )
            for item in items
        ])

    def propose(self, belief: Belief, tools: list[ToolSpec]) -> Optional[Action]:
        if self.index >= len(self.actions):
            return None
        action = self.actions[self.index]
        self.index += 1
        return action


_SYSTEM = (
    "You are the planner of an authorized security-research loop. You choose one "
    "tool at a time from the list you are given, or stop. You never invent a tool, "
    "never act on an asset the operator has not authorized, and never claim a "
    "finding: a tool's output is data, not a verdict. Reply with one JSON object "
    'and nothing else: {"tool": "<name>", "args": {...}, "why": "<one line>"}. '
    'To stop, reply {"tool": "", "why": "<reason>"}.'
)


def _extract_json(text: str) -> Optional[dict[str, Any]]:
    text = text.strip()
    if not text:
        return None
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start == -1 or end <= start:
            return None
        try:
            value = json.loads(text[start:end + 1])
        except json.JSONDecodeError:
            return None
    return value if isinstance(value, dict) else None


def parse_action(text: str) -> tuple[Optional[Action], str, bool]:
    """Parse one action strictly: ``(action, reason, stopped)``.

    ``stopped`` separates "the proposer chose to stop" from "the reply could not
    be read", so a caller never reports an unreadable reply as a clean stop.
    """
    payload = _extract_json(text)
    if payload is None:
        return None, "the reply was not a JSON action", False
    tool = payload.get("tool")
    if tool == "":
        return None, str(payload.get("why", "")) or "the proposer stopped", True
    if not isinstance(tool, str):
        return None, "the reply named no tool", False
    args = payload.get("args")
    if args is None:
        args = {}
    if not isinstance(args, dict):
        return None, "the reply had non-object args", False
    return Action(tool=tool, args=args, why=str(payload.get("why", ""))), "", False


@dataclass
class HostProposer:
    """Read one action per line from a mailbox the hosting agent writes.

    This is how "whatever agent is connected" becomes the model: the loop prints
    its belief and waits, and an agent (OpenHands, an editor, a shell) appends a
    JSON action. Lines are consumed exactly once, so a host can act adaptively.
    With no new line it waits up to ``timeout`` seconds, then stops. A malformed
    line sets ``failed`` and the loop reports ``BLOCKED`` rather than guessing.
    """

    path: str
    timeout: float = 0.0
    poll: float = 0.25
    consumed: int = 0
    last_reason: str = ""
    failed: bool = False

    def _lines(self) -> list[str]:
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                return [line for line in fh.read().splitlines() if line.strip()]
        except FileNotFoundError:
            return []

    def propose(self, belief: Belief, tools: list[ToolSpec]) -> Optional[Action]:
        self.last_reason, self.failed = "", False
        deadline = time.monotonic() + max(0.0, self.timeout)
        while True:
            lines = self._lines()
            if len(lines) > self.consumed:
                action, reason, stopped = parse_action(lines[self.consumed])
                self.consumed += 1
                if action is None and not stopped:
                    self.failed = True
                    self.last_reason = f"the host action is invalid: {reason}"
                else:
                    self.last_reason = reason
                return action
            if time.monotonic() >= deadline:
                self.last_reason = "the host provided no further action"
                return None
            time.sleep(self.poll)


@dataclass
class LLMProposer:
    """Ask a configured router for one JSON action per step."""

    router: Any
    system: str = _SYSTEM
    last_reason: str = ""

    def build_prompt(self, belief: Belief, tools: list[ToolSpec]) -> str:
        lines = ["Registered tools (name — access/effect):"]
        for spec in tools:
            lines.append(f"- {spec.name} — {spec.access.value}/{spec.effect.value}")
        block = frame_untrusted(belief.render(), label="history")
        return "\n".join(lines) + "\n\n" + block + "\n\nChoose one action as JSON."

    def propose(self, belief: Belief, tools: list[ToolSpec]) -> Optional[Action]:
        self.last_reason = ""
        try:
            result = self.router.complete(self.build_prompt(belief, tools),
                                          system=self.system)
        except Exception as exc:  # a provider failure is a stop, never a guess
            self.last_reason = f"provider error: {exc}"
            return None

        ok = getattr(result, "ok", True)
        if ok is False:
            self.last_reason = f"provider refused: {getattr(result, 'error', '')}"
            return None
        text = getattr(result, "text", None)
        if text is None:
            text = result if isinstance(result, str) else str(result)

        action, reason, _stopped = parse_action(str(text))
        self.last_reason = "" if action is not None else reason
        return action


def build_proposer(
    router: Any = None,
    script: Iterable[dict[str, Any]] | None = None,
    host_path: str = "",
    host_timeout: float = 0.0,
) -> tuple[Optional[Proposer], str]:
    """Return ``(proposer, reason)``; ``(None, reason)`` means no provider."""
    if script is not None:
        return ScriptedProposer.from_dicts(script), "scripted"
    if host_path:
        return HostProposer(host_path, timeout=host_timeout), "host"
    if router is not None:
        return LLMProposer(router), "provider"
    return None, (
        "NO_PROVIDER: no model is configured and no --script was given; a loop "
        "with no proposer is not a success, so nothing ran"
    )


__all__ = [
    "Action",
    "HostProposer",
    "LLMProposer",
    "Proposer",
    "ScriptedProposer",
    "build_proposer",
    "parse_action",
]
