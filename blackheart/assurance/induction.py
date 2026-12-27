"""Induction over a target's reachable state set.

The certifier answers "is there a sequence up to depth D that breaks the
invariant" by enumerating sequences. This module answers a different question,
and it is the one a proof needs: **is the reachable state set closed under every
operation, and does every state in it satisfy the invariant?** If both hold, the
invariant holds for every reachable state at *any* sequence length -- not just
up to a bound.

The state space is finite and declared (the alphabet is the operations, the
actors allowed to invoke them, and the parameter boundary values), so this is a
real induction over that space, not a sample. Two limits are printed with every
result:

* the alphabet is the *declared* one -- an operation or parameter value outside
  it is not covered, and the result says how many symbols it used;
* a target whose reachable set does not close within the state or depth bound is
  ``UNKNOWN``, never ``INDUCTIVE``. The frontier size is reported.

A ``VIOLATED`` result carries the shortest sequence that reaches the violating
state, so it is a counterexample, not a failure of the proof.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Optional

from ..invariants.engine import Target
from .certify import AlphabetEntry, _state_key, build_alphabet

INDUCTIVE = "INDUCTIVE"
VIOLATED = "VIOLATED"
UNKNOWN = "UNKNOWN"


@dataclass
class Graph:
    """The reachable state graph over the declared alphabet."""

    states: dict[Any, Any] = field(default_factory=dict)
    paths: dict[Any, tuple[dict, ...]] = field(default_factory=dict)
    edges: list[tuple[Any, AlphabetEntry, Any]] = field(default_factory=list)
    frontier: set[Any] = field(default_factory=set)
    truncated: bool = False
    symbols: int = 0

    @property
    def closed(self) -> bool:
        return not self.truncated and not self.frontier


@dataclass(frozen=True)
class InductionResult:
    target: str
    invariant: str
    verdict: str
    states: int = 0
    edges: int = 0
    symbols: int = 0
    depth: int = 0
    closed: bool = False
    sequence: tuple[dict, ...] = ()
    reason: str = ""

    @property
    def proved(self) -> bool:
        return self.verdict == INDUCTIVE

    def line(self) -> str:
        if self.verdict == VIOLATED:
            steps = " -> ".join(
                f"{s['op']}({', '.join(f'{k}={v}' for k, v in s['params'].items())})"
                for s in self.sequence) or "(initial state)"
            return (f"VIOLATED {self.invariant} -- {self.reason}; sequence: {steps}")
        if self.verdict == UNKNOWN:
            return f"UNKNOWN {self.invariant} -- {self.reason}"
        return (f"INDUCTIVE {self.invariant} -- the reachable set is closed under "
                f"every operation ({self.states} state(s), {self.edges} edge(s), "
                f"{self.symbols} symbol(s), depth {self.depth}) and every state "
                f"satisfies it; this holds for sequences of any length over the "
                f"declared alphabet")

    def to_dict(self) -> dict:
        return {"target": self.target, "invariant": self.invariant,
                "verdict": self.verdict, "states": self.states,
                "edges": self.edges, "symbols": self.symbols,
                "depth": self.depth, "closed": self.closed,
                "sequence": [dict(s) for s in self.sequence],
                "reason": self.reason}


def explore(target: Target, *, depth: int = 3, max_states: int = 20_000,
            actor_filter: tuple[str, ...] = ()) -> Graph:
    """Breadth-first over the reachable state set, deduplicated by state."""
    alphabet = build_alphabet(target, actor_filter=actor_filter)
    graph = Graph(symbols=len(alphabet))
    root = target.reset()
    root_key = _state_key(root)
    graph.states[root_key] = copy.deepcopy(root)
    graph.paths[root_key] = ()
    frontier: list[tuple[Any, Any, int]] = [(root_key, root, 0)]
    while frontier:
        key, state, distance = frontier.pop(0)
        for entry in alphabet:
            nxt = copy.deepcopy(state)
            try:
                target.step(nxt, entry.op, entry.actor, dict(entry.params))
            except Exception:  # noqa: BLE001 -- an invalid step is a dead branch
                continue
            nxt_key = _state_key(nxt)
            graph.edges.append((key, entry, nxt_key))
            if nxt_key in graph.states:
                continue
            if len(graph.states) >= max_states:
                graph.truncated = True
                continue
            graph.states[nxt_key] = nxt
            # The first discovery is the shortest path (BFS), so every state
            # carries its witness sequence -- including one past the depth bound,
            # whose violation is still a real counterexample.
            graph.paths[nxt_key] = graph.paths[key] + ({
                "op": entry.op, "actor": entry.actor,
                "params": dict(entry.params)},)
            if distance + 1 <= depth:
                frontier.append((nxt_key, nxt, distance + 1))
            else:
                graph.frontier.add(nxt_key)
    return graph


def _path_to(graph: Graph, key: Any) -> tuple[dict, ...]:
    return graph.paths.get(key, ())


def induct(target: Target, invariant: Any, *, depth: int = 3,
           max_states: int = 20_000,
           actor_filter: tuple[str, ...] = ()) -> InductionResult:
    """Prove ``invariant`` over the reachable set, or return a counterexample."""
    graph = explore(target, depth=depth, max_states=max_states,
                    actor_filter=actor_filter)
    return induct_over(graph, invariant, depth=depth, max_states=max_states,
                       target_name=getattr(target, "name", "target"))


def induct_over(graph: Graph, invariant: Any, *, depth: int = 3,
                max_states: int = 20_000,
                target_name: str = "target") -> InductionResult:
    """The induction check over an already-explored graph, without re-exploring."""
    inv_id = getattr(invariant, "inv_id", str(invariant))
    unevaluable = 0
    for key, state in graph.states.items():
        outcome = invariant.evaluate(state)
        if outcome is False:
            sequence = _path_to(graph, key)
            return InductionResult(
                target=target_name, invariant=inv_id,
                verdict=VIOLATED, states=len(graph.states),
                edges=len(graph.edges), symbols=graph.symbols, depth=depth,
                closed=graph.closed, sequence=sequence,
                reason=("a reachable state violates the invariant"
                        if sequence else "the initial state violates the invariant"))
        if outcome is None:
            unevaluable += 1
    if unevaluable:
        return InductionResult(
            target=target_name, invariant=inv_id,
            verdict=UNKNOWN, states=len(graph.states), edges=len(graph.edges),
            symbols=graph.symbols, depth=depth, closed=graph.closed,
            reason=(f"the invariant could not be evaluated on {unevaluable} "
                    f"state(s); an unevaluable predicate is not a proof"))
    if graph.truncated:
        return InductionResult(
            target=target_name, invariant=inv_id,
            verdict=UNKNOWN, states=len(graph.states), edges=len(graph.edges),
            symbols=graph.symbols, depth=depth, closed=False,
            reason=(f"the state bound ({max_states}) stopped the exploration; "
                    f"the reachable set did not close"))
    if not graph.closed:
        return InductionResult(
            target=target_name, invariant=inv_id,
            verdict=UNKNOWN, states=len(graph.states), edges=len(graph.edges),
            symbols=graph.symbols, depth=depth, closed=False,
            reason=(f"the reachable set did not close within depth {depth} "
                    f"({len(graph.frontier)} state(s) at the frontier); a deeper "
                    f"bound is a next action, not a negative"))
    return InductionResult(
        target=target_name, invariant=inv_id,
        verdict=INDUCTIVE, states=len(graph.states), edges=len(graph.edges),
        symbols=graph.symbols, depth=depth, closed=True,
        reason="closed under every operation and every state satisfies it")


PRESERVED = "PRESERVED"
BROKEN = "BROKEN"


@dataclass(frozen=True)
class RefinementResult:
    old: str
    new: str
    verdict: str
    invariants: tuple[str, ...] = ()
    witness: Optional[InductionResult] = None
    reason: str = ""

    def line(self) -> str:
        if self.verdict == BROKEN and self.witness is not None:
            return f"BROKEN {self.new} -- {self.witness.line()}"
        if self.verdict == PRESERVED:
            return (f"PRESERVED {self.new} -- every invariant of {self.old} is "
                    f"inductive over the new target ({len(self.invariants)} "
                    f"checked): {self.reason}")
        return f"UNKNOWN {self.new} -- {self.reason}"

    def to_dict(self) -> dict:
        return {"old": self.old, "new": self.new, "verdict": self.verdict,
                "invariants": list(self.invariants),
                "witness": self.witness.to_dict() if self.witness else None,
                "reason": self.reason}


def refine(old_target: Target, new_target: Target, *, depth: int = 3,
           max_states: int = 20_000,
           invariants: Optional[list[Any]] = None) -> RefinementResult:
    """Do the old model's invariants still hold on the new model?

    This is the upgrade question: a protocol ships a new implementation, and the
    properties the old one guaranteed are exactly what the change can break. A
    ``BROKEN`` result carries the sequence, so it is a lead about the upgrade
    before anyone can exploit it.
    """
    old_invariants = invariants if invariants is not None else old_target.invariants()
    names = tuple(getattr(inv, "inv_id", str(inv)) for inv in old_invariants)
    if not old_invariants:
        return RefinementResult(getattr(old_target, "name", "old"),
                                getattr(new_target, "name", "new"), UNKNOWN,
                                reason="the old target declares no invariant to preserve")
    results = [induct(new_target, inv, depth=depth, max_states=max_states)
               for inv in old_invariants]
    broken = [r for r in results if r.verdict == VIOLATED]
    if broken:
        return RefinementResult(
            getattr(old_target, "name", "old"),
            getattr(new_target, "name", "new"), BROKEN, names, broken[0],
            f"{len(broken)} of {len(results)} invariant(s) no longer hold")
    unknown = [r for r in results if r.verdict != INDUCTIVE]
    if unknown:
        return RefinementResult(
            getattr(old_target, "name", "old"),
            getattr(new_target, "name", "new"), UNKNOWN, names,
            reason="; ".join(r.reason for r in unknown))
    return RefinementResult(
        getattr(old_target, "name", "old"),
        getattr(new_target, "name", "new"), PRESERVED, names,
        reason=f"{len(results)} invariant(s) inductive over the new target")
