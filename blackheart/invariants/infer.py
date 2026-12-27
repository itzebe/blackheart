"""Infer the invariants a target already obeys, instead of requiring them.

Every engine in this repository needs a *declared* property. That is the real
bottleneck: the search is not what is missing, the statement is. This module
generates a candidate set from the target's own state shape -- non-negativity,
conservation of a ledger against its total, membership of a ledger value in its
total -- and runs Houdini elimination: explore the reachable states once, drop
every candidate a state falsifies, keep and report the survivors.

Two honest rules:

* a survivor is *consistent with the explored states*, not proved. It becomes a
  proof only through ``assurance.induction`` and only when the reachable set
  closes; this module hands the candidate over, it never certifies it.
* the template set is the ceiling. A property no template expresses is not found,
  and the result says so rather than reading as "these are all the invariants".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Optional

from ..assurance.induction import explore
from ..invariants.engine import InvariantSpec

_LEDGERS = ("balances", "balanceof", "shares", "amounts", "deposits", "claims",
            "redeemable", "owed", "entries", "debts", "balancesof")
_TOTALS = ("total", "totalsupply", "totalshares", "supply", "totaldeposits",
           "totalassets", "totaltokens")


def _normal(name: str) -> str:
    """``total_shares`` and ``totalShares`` are the same ledger name."""
    return name.replace("_", "").lower()


@dataclass(frozen=True)
class Candidate:
    inv_id: str
    title: str
    predicate: Callable[[Any], bool]
    kind: str


@dataclass(frozen=True)
class Falsification:
    inv_id: str
    sequence: tuple[dict, ...]
    reason: str

    def to_dict(self) -> dict:
        return {"invariant": self.inv_id, "sequence": [dict(s) for s in self.sequence],
                "reason": self.reason}


@dataclass
class InferenceResult:
    target: str
    candidates: int
    survivors: tuple[str, ...]
    falsified: tuple[Falsification, ...]
    unevaluable: tuple[str, ...]
    states: int
    closed: bool
    reason: str = ""

    def line(self) -> str:
        kept = ", ".join(self.survivors) if self.survivors else "(none)"
        parts = [f"inferred {len(self.survivors)} of {self.candidates} candidate(s) "
                 f"over {self.states} reachable state(s): {kept}"]
        if self.falsified:
            parts.append("falsified: " + ", ".join(
                f"{f.inv_id} by {self._steps(f.sequence)}" for f in self.falsified))
        if self.unevaluable:
            parts.append("unevaluable: " + ", ".join(self.unevaluable))
        parts.append("a survivor is consistent with the explored states, not proved; "
                     "the template set is the ceiling")
        return "; ".join(parts)

    @staticmethod
    def _steps(sequence: tuple[dict, ...]) -> str:
        if not sequence:
            return "the initial state"
        return " -> ".join(f"{s['op']}" for s in sequence)

    def to_dict(self) -> dict:
        return {"target": self.target, "candidates": self.candidates,
                "survivors": list(self.survivors),
                "falsified": [f.to_dict() for f in self.falsified],
                "unevaluable": list(self.unevaluable), "states": self.states,
                "closed": self.closed, "reason": self.reason}


def _walk(snapshot: dict) -> tuple[list[str], dict[str, dict]]:
    scalars: list[str] = []
    ledgers: dict[str, dict] = {}
    for name, value in snapshot.items():
        if isinstance(value, dict):
            ledgers[name] = value
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            scalars.append(name)
    return scalars, ledgers


def candidates(target: Any) -> list[Candidate]:
    """The template set: non-negativity, ledger conservation, membership."""
    snapshot = target.snapshot(target.reset())
    scalars, ledgers = _walk(snapshot)
    out: list[Candidate] = []

    def scalar_value(state: Any, name: str) -> Any:
        return target.snapshot(state).get(name, 0)

    def ledger_value(state: Any, name: str, actor: str) -> Any:
        return target.snapshot(state).get(name, {}).get(actor, 0)

    def ledger_sum(state: Any, name: str) -> Any:
        return sum(target.snapshot(state).get(name, {}).values())

    def nonneg_scalar(name: str) -> Callable[[Any], bool]:
        def predicate(state: Any) -> bool:
            return bool(scalar_value(state, name) >= 0)
        return predicate

    def nonneg_member(name: str, actor: str) -> Callable[[Any], bool]:
        def predicate(state: Any) -> bool:
            return bool(ledger_value(state, name, actor) >= 0)
        return predicate

    def conserved(ledger: str, total: str) -> Callable[[Any], bool]:
        def predicate(state: Any) -> bool:
            return bool(ledger_sum(state, ledger) == scalar_value(state, total))
        return predicate

    def member(ledger: str, total: str) -> Callable[[Any], bool]:
        def predicate(state: Any) -> bool:
            return all(value <= scalar_value(state, total)
                       for value in target.snapshot(state).get(ledger, {}).values())
        return predicate

    for name in scalars:
        out.append(Candidate(f"nonneg:{name}", f"{name} is never negative",
                             nonneg_scalar(name), "nonneg"))
    for name, values in ledgers.items():
        for actor in values:
            out.append(Candidate(
                f"nonneg:{name}[{actor}]", f"{name}[{actor}] is never negative",
                nonneg_member(name, actor), "nonneg"))

    for ledger in ledgers:
        if _normal(ledger) not in _LEDGERS:
            continue
        for total in scalars:
            if _normal(total) not in _TOTALS:
                continue
            out.append(Candidate(
                f"conservation:{ledger}=={total}",
                f"the sum of {ledger} equals {total}",
                conserved(ledger, total), "conservation"))
            out.append(Candidate(
                f"member:{ledger}<=total:{total}",
                f"every {ledger} entry is at most {total}",
                member(ledger, total), "membership"))
    return out


def infer(target: Any, *, depth: int = 3, max_states: int = 20_000,
          candidate_set: Optional[list[Candidate]] = None) -> InferenceResult:
    """Houdini elimination over the reachable states: drop what a state falsifies."""
    pool = candidate_set if candidate_set is not None else candidates(target)
    graph = explore(target, depth=depth, max_states=max_states)
    return infer_over(graph, target, pool)


def infer_over(graph: Any, target: Any, pool: list[Candidate]) -> InferenceResult:
    """The elimination over an already-explored graph (no re-exploration)."""
    survivors: list[str] = []
    falsified: list[Falsification] = []
    unevaluable: list[str] = []
    for candidate in pool:
        verdict = "survived"
        for key, state in graph.states.items():
            try:
                holds = bool(candidate.predicate(state))
            except Exception:  # noqa: BLE001 -- an unevaluable predicate is not a pass
                verdict = "unevaluable"
                break
            if not holds:
                falsified.append(Falsification(
                    candidate.inv_id, graph.paths.get(key, ()),
                    "a reachable state falsifies the candidate"))
                verdict = "falsified"
                break
        if verdict == "survived":
            survivors.append(candidate.inv_id)
        elif verdict == "unevaluable":
            unevaluable.append(candidate.inv_id)
    return InferenceResult(
        target=getattr(target, "name", "target"), candidates=len(pool),
        survivors=tuple(survivors), falsified=tuple(falsified),
        unevaluable=tuple(unevaluable), states=len(graph.states),
        closed=graph.closed,
        reason=("the reachable set closed" if graph.closed
                else "the reachable set did not close within the bound"))


def as_specs(target: Any, result: InferenceResult) -> list[InvariantSpec]:
    """Turn the survivors back into executable specs for the certifier."""
    pool = {candidate.inv_id: candidate for candidate in candidates(target)}
    return [InvariantSpec(inv_id, pool[inv_id].title, pool[inv_id].predicate)
            for inv_id in result.survivors if inv_id in pool]


@dataclass(frozen=True)
class InferredProof:
    """The survivors of ``infer``, split into proved / violated / unproved.

    A survivor is only *consistent* with the explored states. Handing it to
    induction turns it into a proof when the reachable set closes and every
    state satisfies it -- and leaves it ``UNKNOWN`` (never clean) otherwise.
    """

    target: str
    candidates: int
    survivors: tuple[str, ...]
    proved: tuple[str, ...]
    violated: tuple[str, ...]
    unknown: tuple[tuple[str, str], ...]
    states: int
    closed: bool

    def line(self) -> str:
        parts = [
            f"inferred {len(self.survivors)} survivor(s) of {self.candidates}; "
            f"proved {len(self.proved)}: {', '.join(self.proved) or '(none)'}"
        ]
        if self.violated:
            parts.append("violated: " + ", ".join(self.violated))
        if self.unknown:
            parts.append("unproved, not a proof: " + ", ".join(
                f"{inv} ({reason})" for inv, reason in self.unknown))
        parts.append("a survivor is consistent with the explored states; only an "
                     "INDUCTIVE verdict is a proof, and it is over the declared "
                     "alphabet and depth")
        return "; ".join(parts)

    def to_dict(self) -> dict:
        return {
            "target": self.target, "candidates": self.candidates,
            "survivors": list(self.survivors), "proved": list(self.proved),
            "violated": list(self.violated),
            "unknown": [{"invariant": inv, "reason": reason}
                        for inv, reason in self.unknown],
            "states": self.states, "closed": self.closed,
        }


def prove_inferred(target: Any, *, depth: int = 3,
                   max_states: int = 20_000) -> InferredProof:
    """Infer the invariants a target obeys, then prove each survivor by induction.

    One exploration serves both steps, so a survivor is proved over exactly the
    reachable set it was inferred over. ``infer`` drops a candidate only when a
    reachable state falsifies it, so a survivor is consistent, not proved; this
    feeds every survivor to the induction check and reports the subset whose
    reachable set closes under every operation and satisfies it -- the honest
    upgrade from "candidate" to "proved", still bounded by the alphabet and depth.
    """
    from ..assurance.induction import (
        INDUCTIVE, VIOLATED, explore, induct_over,
    )

    pool = candidates(target)
    graph = explore(target, depth=depth, max_states=max_states)
    result = infer_over(graph, target, pool)
    proved: list[str] = []
    violated: list[str] = []
    unknown: list[tuple[str, str]] = []
    for spec in as_specs(target, result):
        outcome = induct_over(graph, spec, depth=depth, max_states=max_states,
                              target_name=result.target)
        if outcome.verdict == INDUCTIVE:
            proved.append(spec.inv_id)
        elif outcome.verdict == VIOLATED:
            violated.append(spec.inv_id)
        else:
            unknown.append((spec.inv_id, outcome.reason))
    return InferredProof(
        target=getattr(target, "name", "target"),
        candidates=result.candidates, survivors=result.survivors,
        proved=tuple(proved), violated=tuple(violated), unknown=tuple(unknown),
        states=result.states, closed=result.closed)
