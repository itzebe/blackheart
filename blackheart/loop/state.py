"""The loop's belief state: what it tried, what it learned, what it is left with.

The state is deliberately small and serialisable. It is the thing a proposer
reads and the thing an operator inspects afterwards, so it carries the framed
output of every step and a *progress digest* that a stalled loop can be stopped
on. It asserts nothing: a fact is text the tool produced, never a verdict.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Step:
    """One proposed action and what happened to it."""

    index: int
    tool: str
    args: dict[str, Any]
    allowed: bool
    reason: str
    ok: bool = False
    output: str = ""
    framed: str = ""
    stop: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "tool": self.tool,
            "args": self.args,
            "allowed": self.allowed,
            "reason": self.reason,
            "ok": self.ok,
            "output": self.output,
            "framed": self.framed,
            "stop": self.stop,
        }

    def signature(self) -> str:
        """What makes two steps 'the same work': tool, args and output."""
        payload = json.dumps(
            {"tool": self.tool, "args": self.args, "output": self.output},
            sort_keys=True, default=str,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class Belief:
    """Everything the loop knows: the goal, the facts, and the step history."""

    goal: str = ""
    facts: dict[str, Any] = field(default_factory=dict)
    steps: list[Step] = field(default_factory=list)

    def observe(self, step: Step) -> None:
        self.steps.append(step)

    def learn(self, key: str, value: Any) -> None:
        self.facts[key] = value

    def last(self, n: int = 1) -> list[Step]:
        return self.steps[-n:]

    def stalled(self, limit: int) -> bool:
        """True when the last ``limit`` steps did the same work for the same output.

        A loop that keeps calling a read tool and getting the same answer has
        learned nothing, so continuing would only spend budget. Two *different*
        tools with the same output are not stalled -- the work differed.
        """
        if limit <= 0 or len(self.steps) < limit:
            return False
        recent = self.steps[-limit:]
        return len({s.signature() for s in recent}) == 1

    def render(self) -> str:
        """A compact, framed history for a proposer to read as data."""
        lines = [f"goal: {self.goal or '(none)'}"]
        if self.facts:
            lines.append("facts:")
            for key in sorted(self.facts):
                lines.append(f"  {key}: {self.facts[key]}")
        lines.append("steps:")
        for step in self.steps:
            status = "ok" if step.ok else ("refused" if not step.allowed else "failed")
            lines.append(f"  [{step.index}] {step.tool} {step.args} -> {status}: {step.reason}")
            if step.output:
                excerpt = step.output.strip().replace("\n", " ")[:280]
                lines.append(f"      {excerpt}")
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "goal": self.goal,
            "facts": self.facts,
            "steps": [s.to_dict() for s in self.steps],
        }


__all__ = ["Belief", "Step"]
