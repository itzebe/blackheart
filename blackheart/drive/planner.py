"""Self-directed planning: decide the next thing to look at, and say why.

This module contains **no engine**. It is a pure ranking over signals the
engines already produced, so the operator (and the test suite) can read exactly
why one item outranks another. The point is that BLACKHEART answers "what next"
itself instead of asking the operator to choose.

Every ``Action`` names the engine that will run it, so a plan is also a to-do
list the driver can execute without further input.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

#: Priority bands (higher = look sooner). They are named constants, not a hidden
#: weight, so the ordering is auditable and stable.
P_WITNESS = 100              # the certifier already found a model violation
P_CLAIM_FALSIFIED = 85       # the code's own claim is broken
P_FLOW_UNGUARDED = 75        # unprivileged input reaches a sensitive sink
P_CHAIN = 65                 # primitives compose into a value-release path
P_CLAIM_SURVIVED = 55        # claim held only within a bound; attack the blind spot
P_PRIMITIVE = 45             # a distinctive manipulation signal matched
P_FUNCTION_VALUE = 35        # unguarded entry point that moves value
P_FUNCTION_SURFACE = 30      # unguarded entry point with arithmetic / external call
P_CLAIM_UNTESTABLE = 25      # a claim that was never actually tested


@dataclass(frozen=True)
class Action:
    """One thing to look at next, the engine that runs it, and the reason."""

    id: str
    kind: str          # witness | claim | flow | chain | primitive | function
    target: str
    engine: str        # poc | examine | trace | compose | probe
    priority: int
    reason: str
    detail: str = ""

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "kind": self.kind,
            "target": self.target,
            "engine": self.engine,
            "priority": self.priority,
            "reason": self.reason,
            "detail": self.detail,
        }


def _id(kind: str, target: str, detail: str = "") -> str:
    return f"{kind}:{target}" + (f":{detail[:48]}" if detail else "")


def plan(*, witnesses: Iterable[Mapping[str, Any]] = (),
         claims: Iterable[Mapping[str, Any]] = (),
         flows: Iterable[Mapping[str, Any]] = (),
         leads: Iterable[Mapping[str, Any]] = (),
         chains: Iterable[Mapping[str, Any]] = (),
         functions: Iterable[Mapping[str, Any]] = ()) -> list[Action]:
    """Rank the next actions, strongest first. Deterministic; no I/O, no input."""
    actions: list[Action] = []
    seen: set[str] = set()

    def add(action: Action) -> None:
        if action.id in seen:
            return
        seen.add(action.id)
        actions.append(action)

    for witness in witnesses:
        target = str(witness.get("component") or witness.get("target") or "")
        inv = str(witness.get("invariant_id") or "")
        steps = witness.get("steps") or witness.get("minimal_sequence") or []
        add(Action(
            _id("witness", target, inv), "witness", target, "poc", P_WITNESS,
            f"the certifier produced a {inv or 'model'} witness on "
            f"{target or 'the target'}; reproduce it before anything else",
            f"{inv} via {len(steps)} step(s)" if inv else "model witness"))

    for claim in claims:
        status = str(claim.get("status") or "")
        subject = str(claim.get("subject") or claim.get("claim") or "")
        location = str(claim.get("location") or "")
        target = f"{subject} @ {location}" if location else subject
        if status == "FALSIFIED":
            add(Action(
                _id("claim", target, str(claim.get("counterexample") or "")), "claim",
                target, "examine", P_CLAIM_FALSIFIED,
                "the code's own claim is falsified; confirm the counterexample and "
                "turn it into a sequence",
                str(claim.get("counterexample") or claim.get("evidence") or "")))
        elif status == "SURVIVED":
            add(Action(
                _id("claim", target, str(claim.get("blind_spot") or "")), "claim",
                target, "examine", P_CLAIM_SURVIVED,
                "the claim survived only within a bound; attack the blind spot",
                str(claim.get("blind_spot") or "")))
        else:
            add(Action(
                _id("claim", target, status), "claim", target, "examine",
                P_CLAIM_UNTESTABLE,
                "the claim was never actually tested; design a probe",
                str(claim.get("blind_spot") or status)))

    for flow in flows:
        if flow.get("guarded"):
            continue
        target = str(flow.get("function") or flow.get("sink") or "")
        add(Action(
            _id("flow", target, str(flow.get("sink") or "")), "flow", target,
            "trace", P_FLOW_UNGUARDED,
            "unprivileged input reaches a sensitive sink with no guard; trace the "
            "flow to a state change",
            f"{flow.get('source', '')} -> {flow.get('sink', '')}"))

    for chain in chains:
        steps = chain.get("steps") or []
        target = " -> ".join(str(s) for s in steps) or "chain"
        add(Action(
            _id("chain", target), "chain", target, "compose", P_CHAIN,
            "these primitives compose into a value-release path; probe the chain",
            str(chain.get("rationale") or "")))

    for lead in leads:
        pid = str(lead.get("id") or lead.get("name") or "")
        add(Action(
            _id("primitive", pid), "primitive", pid, "probe", P_PRIMITIVE,
            f"a distinctive manipulation signal matched ({pid}); probe it",
            str(lead.get("mechanism") or "")))

    for fn in functions:
        target = str(fn.get("target") or fn.get("name") or "")
        if fn.get("unguarded") and fn.get("moves_value"):
            add(Action(
                _id("function", target), "function", target, "examine",
                P_FUNCTION_VALUE,
                "an unguarded entry point moves value; the certifier saw no witness "
                "yet, so inspect ordering and arithmetic",
                str(fn.get("detail") or "")))
        elif fn.get("unguarded") and (fn.get("has_arithmetic")
                                      or fn.get("has_external_call")):
            add(Action(
                _id("function", target), "function", target, "examine",
                P_FUNCTION_SURFACE,
                "an unguarded entry point has arithmetic or an external call; check it "
                "for a boundary or reentrancy path",
                str(fn.get("detail") or "")))

    actions.sort(key=lambda a: (-a.priority, a.kind, a.target))
    return actions


__all__ = ["Action", "plan", "P_WITNESS", "P_CLAIM_FALSIFIED", "P_FLOW_UNGUARDED",
           "P_CHAIN", "P_CLAIM_SURVIVED", "P_PRIMITIVE", "P_FUNCTION_VALUE",
           "P_FUNCTION_SURFACE", "P_CLAIM_UNTESTABLE"]
