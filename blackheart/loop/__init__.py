"""A provider-driven agent loop over the registered command surface.

This is the "agent" the deterministic drivers (``drive``, ``aede``, ``crew``,
``autohunt``) are not: it asks a proposer for **one action at a time**, guards
that action, runs it, frames the output as untrusted data, and re-plans. It adds
no search engine and no new tool -- every action is a command the repository
already ships -- and it cannot confirm a finding.

Load-bearing rules:

* **Fail closed.** A tool not in the registry is refused; a tool that reaches an
  external asset needs a verified :class:`~blackheart.models.AuthorizationRecord`;
  a write to that asset needs an explicit opt-in as well.
* **Data, not instructions.** Every tool output is framed with a per-call nonce
  (:func:`blackheart.untrusted.frame_untrusted`) and never parsed as a command.
* **Bounded.** Every step charges a :class:`~blackheart.budget.Budget`; a stalled
  loop stops on ``NO_PROGRESS`` rather than spending forever.
* **Auditable.** Each attempt -- allowed or refused -- is appended to a
  hash-chained log, so a refused destructive action is evidence.
* **No provider is not success.** With no proposer the loop returns
  ``NO_PROVIDER`` and runs nothing.

The loop is optional: core research and release still run with zero providers.
"""

from __future__ import annotations

from .core import STATUSES, TERMINAL, LoopConfig, LoopResult, run_loop
from .executors import (
    DEFAULT_HANDLERS,
    Executor,
    FunctionExecutor,
    ScriptedExecutor,
    ToolResult,
    default_executor,
)
from .policy import Decision, decide
from .proposers import (
    Action,
    HostProposer,
    LLMProposer,
    Proposer,
    ScriptedProposer,
    build_proposer,
)
from .state import Belief, Step
from .tools import (
    NETWORK_ARG_KEYS,
    NETWORK_ONLY,
    TARGET_WRITE,
    Access,
    Effect,
    ToolSpec,
    effective_access,
    looks_like_asset,
    named_asset,
    registry,
)

__all__ = [
    "Access",
    "Action",
    "Belief",
    "DEFAULT_HANDLERS",
    "Decision",
    "Effect",
    "Executor",
    "FunctionExecutor",
    "HostProposer",
    "LLMProposer",
    "LoopConfig",
    "LoopResult",
    "NETWORK_ARG_KEYS",
    "NETWORK_ONLY",
    "Proposer",
    "STATUSES",
    "ScriptedExecutor",
    "ScriptedProposer",
    "Step",
    "TARGET_WRITE",
    "TERMINAL",
    "ToolResult",
    "ToolSpec",
    "build_proposer",
    "decide",
    "default_executor",
    "effective_access",
    "looks_like_asset",
    "named_asset",
    "registry",
    "run_loop",
]
