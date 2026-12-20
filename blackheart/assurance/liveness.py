"""Liveness: can a reachable state be one the user can never leave?

Every invariant in this repository is a *safety* property -- "this never
happens". The class this module reaches is the other half: "the funds can never
be withdrawn again". A protocol that accepts a deposit and then reaches a state
where the withdraw path always reverts has not broken a safety invariant; it has
frozen the money, which is routinely a Critical finding and is invisible to every
safety search.

The check is bounded and honest:

* the state graph is the same reachable set the induction engine explores, over
  the declared alphabet;
* a state is a **dead end** when no path from it reaches a state where the goal
  operation is applicable -- applicability is the operation succeeding, which is
  weaker than paying the user back, and the result says so;
* a dead end found is a real witness (the shortest sequence to it is reported);
  no dead end within a bound that did *not* close is ``UNKNOWN``, never "live".

The goal operation is the operator's declaration (``withdraw``, ``redeem``,
``claim``, ``repay`` ...): the tool does not guess what "getting the money out"
means for a protocol.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any

from .induction import explore

DEAD_END = "DEAD_END"
LIVE = "LIVE"
UNKNOWN = "UNKNOWN"
NO_GOAL = "NO_GOAL"


@dataclass(frozen=True)
class LivenessResult:
    target: str
    goal: str
    verdict: str
    states: int = 0
    edges: int = 0
    sequence: tuple[dict, ...] = ()
    reason: str = ""

    def line(self) -> str:
        if self.verdict == DEAD_END:
            steps = " -> ".join(
                f"{s['op']}({', '.join(f'{k}={v}' for k, v in s['params'].items())})"
                for s in self.sequence) or "(initial state)"
            return (f"DEAD END {self.goal} -- {self.reason}; sequence: {steps}")
        if self.verdict == NO_GOAL:
            return f"NO GOAL -- {self.reason}"
        if self.verdict == UNKNOWN:
            return f"UNKNOWN -- {self.reason}"
        return (f"LIVE {self.goal} -- every one of {self.states} reachable state(s) "
                f"has a path to a state where {self.goal} applies, over the "
                f"declared alphabet; applicability is not repayment, and a bound "
                f"that did not close is not live")

    def to_dict(self) -> dict:
        return {"target": self.target, "goal": self.goal, "verdict": self.verdict,
                "states": self.states, "edges": self.edges,
                "sequence": [dict(s) for s in self.sequence],
                "reason": self.reason}


def liveness(target: Any, goal: str, *, depth: int = 3,
             max_states: int = 20_000) -> LivenessResult:
    """Find a reachable state from which ``goal`` can never be invoked again."""
    graph = explore(target, depth=depth, max_states=max_states)
    goal_entries = [entry for entry in
                    {id(e): e for _, e, _ in graph.edges}.values()
                    if entry.op == goal]
    if not goal_entries:
        return LivenessResult(
            getattr(target, "name", "target"), goal, NO_GOAL,
            states=len(graph.states), edges=len(graph.edges),
            reason=f"no operation named {goal!r} is in the declared alphabet")

    applicable: set[Any] = set()
    for key, state in graph.states.items():
        for entry in goal_entries:
            probe = copy.deepcopy(state)
            try:
                target.step(probe, entry.op, entry.actor, dict(entry.params))
            except Exception:  # noqa: BLE001 -- a revert is "not applicable"
                continue
            applicable.add(key)
            break

    reverse: dict[Any, set[Any]] = {key: set() for key in graph.states}
    for source, _, target_key in graph.edges:
        if target_key in reverse:
            reverse[target_key].add(source)
    can_reach: set[Any] = set(applicable)
    frontier = list(applicable)
    while frontier:
        key = frontier.pop()
        for previous in reverse.get(key, ()):
            if previous not in can_reach:
                can_reach.add(previous)
                frontier.append(previous)

    unreachable = [key for key in graph.paths if key not in can_reach]
    if unreachable:
        shortest = min(unreachable, key=lambda k: len(graph.paths[k]))
        return LivenessResult(
            getattr(target, "name", "target"), goal, DEAD_END,
            states=len(graph.states), edges=len(graph.edges),
            sequence=graph.paths[shortest],
            reason=(f"a reachable state has no path to a state where {goal} "
                    f"applies, over the declared alphabet"))
    if not graph.closed:
        return LivenessResult(
            getattr(target, "name", "target"), goal, UNKNOWN,
            states=len(graph.states), edges=len(graph.edges),
            reason=(f"the reachable set did not close within the bound "
                    f"({len(graph.frontier)} frontier state(s)); no dead end "
                    f"found is not live"))
    return LivenessResult(
        getattr(target, "name", "target"), goal, LIVE,
        states=len(graph.states), edges=len(graph.edges),
        reason="every reachable state can still reach the goal")
