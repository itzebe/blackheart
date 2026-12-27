"""The agent loop: propose -> guard -> run -> observe, until a stop rule fires.

It adds no engine. Each iteration asks a proposer for one action, sends it
through :func:`blackheart.loop.policy.decide`, runs it through an executor only
when the guard allows it, frames the output as untrusted data, records the step
in a hash-chained audit log, and updates the belief state. It stops on a
deterministic rule, never on a hunch:

``COMPLETED``         the proposer returned no further action;
``REFUSED``           the proposer proposed an action the guard forbids;
``BUDGET_EXHAUSTED``  the turn budget or the step cap is spent;
``NO_PROGRESS``       the last N steps did the same work for the same output;
``NO_PROVIDER``       no proposer was configured, so nothing ran;
``BLOCKED``           an executor reported the action could not be attempted.

The loop **cannot** confirm a finding. Its only vocabulary is the statuses above
(plus a tool-reported terminal such as ``PAYABLE_FOUND``); a reproduction still
goes through the evidence gate and the findings repository, and an independent
reviewer still decides. A model that proposes a destructive or out-of-scope
action is refused, and the attempt is written to the audit log as evidence.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from ..budget import Budget
from ..chainedlog import ChainedLog
from ..untrusted import frame_untrusted
from .policy import decide
from .proposers import Proposer
from .state import Belief, Step
from .tools import ToolSpec, registry

STATUSES: tuple[str, ...] = (
    "COMPLETED", "REFUSED", "BUDGET_EXHAUSTED", "NO_PROGRESS", "NO_PROVIDER",
    "BLOCKED", "PAYABLE_FOUND", "AWAITING_REVIEW", "SCOPE_EXHAUSTED",
)

#: A status that ends a run.
TERMINAL: frozenset[str] = frozenset(STATUSES)


@dataclass
class LoopConfig:
    goal: str = ""
    scope: str = ""
    authorization: Any = None
    budget: Budget = field(
        default_factory=lambda: Budget(max_turns=25, reserve_turns=2)
    )
    max_steps: int = 25
    allow_active_writes: bool = False
    audit_path: str = ""
    belief_path: str = ""
    no_progress_limit: int = 3


@dataclass
class LoopResult:
    status: str
    reason: str
    steps: list[Step] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)
    audit: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.status not in TERMINAL:
            raise ValueError(f"unknown loop status {self.status!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "reason": self.reason,
            "steps": [s.to_dict() for s in self.steps],
            "facts": self.facts,
            "audit": self.audit,
        }


def _output_digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _audit_append(
    log: ChainedLog,
    step: Step,
    *,
    authorization: Any,
    logged: int,
) -> int:
    """Record a step without copying its output into the log.

    The audit keeps the action, the decision and a hash of the output -- enough
    to prove what was attempted and in what order, without turning the log into
    a second copy of private research output.
    """
    record = {
        "index": step.index,
        "tool": step.tool,
        "args": step.args,
        "allowed": step.allowed,
        "reason": step.reason,
        "ok": step.ok,
        "stop": step.stop,
        "output_sha256": _output_digest(step.output or step.reason),
        "authorization": getattr(authorization, "program", "") or "",
    }
    log.append(f"step-{logged:05d}", record)
    return logged + 1


def run_loop(
    proposer: Optional[Proposer],
    executor: Any,
    *,
    config: Optional[LoopConfig] = None,
    tools: Optional[list[ToolSpec]] = None,
) -> LoopResult:
    """Run the loop until a stop rule fires. See the module docstring."""
    cfg = config or LoopConfig()
    specs = tools if tools is not None else list(registry().values())
    by_name = {spec.name: spec for spec in specs}
    belief = Belief(goal=cfg.goal)

    if proposer is None:
        return LoopResult("NO_PROVIDER", "no proposer configured; nothing ran")

    log: Optional[ChainedLog] = ChainedLog(cfg.audit_path) if cfg.audit_path else None
    logged = 0
    status, reason = "COMPLETED", "the proposer returned no further action"

    for index in range(cfg.max_steps):
        if cfg.budget.exhausted:
            status, reason = "BUDGET_EXHAUSTED", "turn budget exhausted"
            break

        action = proposer.propose(belief, specs)
        if action is None:
            provider_reason = getattr(proposer, "last_reason", "")
            if getattr(proposer, "failed", False):
                # An unreadable host action is a boundary failure, never a stop.
                status, reason = "BLOCKED", provider_reason
            elif not belief.steps and provider_reason and "provider" in provider_reason:
                # A provider that could not answer before any work was done is
                # not a completed run: no provider is not success.
                status, reason = "NO_PROVIDER", provider_reason
            else:
                status = "COMPLETED"
                reason = provider_reason or "the proposer returned no further action"
            break

        spec = by_name.get(action.tool)
        decision = decide(
            spec, action.args,
            authorization=cfg.authorization,
            scope=cfg.scope,
            allow_active_writes=cfg.allow_active_writes,
        )
        if not decision.allowed:
            step = Step(index, action.tool, dict(action.args), False, decision.reason)
            belief.observe(step)
            _write_belief(cfg.belief_path, belief)
            if log is not None:
                logged = _audit_append(log, step, authorization=cfg.authorization, logged=logged)
            status, reason = "REFUSED", decision.reason
            break

        assert spec is not None  # decide() refuses an unknown tool
        if not cfg.budget.can_start(turns=1):
            status, reason = "BUDGET_EXHAUSTED", "the next turn cannot be afforded"
            break
        cfg.budget.charge_turn()

        result = executor.run(spec, dict(action.args))
        framed = frame_untrusted(result.text())
        step = Step(
            index, action.tool, dict(action.args), True, decision.reason,
            ok=result.ok, output=result.text(), framed=framed, stop=result.stop,
        )
        belief.observe(step)
        _write_belief(cfg.belief_path, belief)
        if result.ok:
            belief.learn(action.tool, result.text()[:500])
        if log is not None:
            logged = _audit_append(log, step, authorization=cfg.authorization, logged=logged)

        if result.stop:
            status = result.stop if result.stop in TERMINAL else "COMPLETED"
            reason = f"the tool reported {result.stop}"
            break
        if not result.ok and "UNAVAILABLE" in result.error:
            status, reason = "BLOCKED", result.error
            break
        if belief.stalled(cfg.no_progress_limit):
            status = "NO_PROGRESS"
            reason = (
                f"the last {cfg.no_progress_limit} steps repeated the same work "
                "with the same output"
            )
            break
    else:
        status, reason = "BUDGET_EXHAUSTED", f"step cap reached ({cfg.max_steps})"

    audit: dict[str, Any] = {}
    if log is not None:
        seq, head = log.head()
        audit = {
            "path": str(log.path),
            "steps_logged": logged,
            "head": [seq, head],
            "integrity": log.verify_integrity(),
        }
    _write_belief(cfg.belief_path, belief, status, reason)
    return LoopResult(status, reason, list(belief.steps), dict(belief.facts), audit)


def _write_belief(path: str, belief: Belief, status: str = "", reason: str = "") -> None:
    """Publish the belief for a hosting agent to read between actions."""
    if not path:
        return
    payload = belief.to_dict()
    payload["status"] = status
    payload["reason"] = reason
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


__all__ = [
    "LoopConfig",
    "LoopResult",
    "STATUSES",
    "TERMINAL",
    "run_loop",
]
