"""Self-directed planning: decide the next thing to look at, and say why.

This module contains **no engine**. It is a pure ranking over signals the
engines already produced, so the operator (and the test suite) can read exactly
why one item outranks another. The point is that BLACKHEART answers "what next"
itself instead of asking the operator to choose.

Every ``Action`` names the engine that will run it and the invariant family it
must certify, so a plan is also a to-do list the driver can execute without
further input.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

#: Priority bands (higher = look sooner). They are named constants, not a hidden
#: weight, so the ordering is auditable and stable.
P_WITNESS = 100              # the certifier already found a model violation
P_CLAIM_FALSIFIED = 85       # the code's own claim is broken
P_COMPOSITION = 80           # a declared link: only the composition moves that state
P_FLOW_UNGUARDED = 75        # unprivileged input reaches a sensitive sink
P_CHAIN = 65                 # primitives compose into a value-release path
P_CLAIM_SURVIVED = 55        # claim held only within a bound; attack the blind spot
P_PRIMITIVE = 45             # a distinctive manipulation signal matched
P_FUNCTION_VALUE = 35        # unguarded entry point that moves value
P_FUNCTION_SURFACE = 30      # unguarded entry point with arithmetic / external call
P_CLAIM_UNTESTABLE = 25      # a claim that was never actually tested

#: Sink kinds whose invariant family is value conservation, not authorization.
_CONSERVATION_SINKS = frozenset({"asset-movement", "call", "external-call", "state-write"})


@dataclass(frozen=True)
class Action:
    """One thing to look at next, the engine that runs it, and the reason."""

    id: str
    kind: str          # witness | claim | protocol | flow | chain | primitive | function
    target: str
    engine: str        # poc | examine | trace | compose | probe
    priority: int
    reason: str
    detail: str = ""
    #: The invariant family the action must certify (e.g. ``"conservation:"``).
    #: Empty means no executable invariant -- a fork probe is needed instead.
    hint: str = ""

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "kind": self.kind,
            "target": self.target,
            "engine": self.engine,
            "priority": self.priority,
            "reason": self.reason,
            "detail": self.detail,
            "hint": self.hint,
        }


def _id(kind: str, target: str, detail: str = "") -> str:
    return f"{kind}:{target}" + (f":{detail[:48]}" if detail else "")


def plan(*, witnesses: Iterable[Mapping[str, Any]] = (),
         claims: Iterable[Mapping[str, Any]] = (),
         flows: Iterable[Mapping[str, Any]] = (),
         leads: Iterable[Mapping[str, Any]] = (),
         chains: Iterable[Mapping[str, Any]] = (),
         functions: Iterable[Mapping[str, Any]] = (),
         compositions: Iterable[Mapping[str, Any]] = ()) -> list[Action]:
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
            f"{inv} via {len(steps)} step(s)" if inv else "model witness",
            hint=inv))

    for claim in claims:
        status = str(claim.get("status") or "")
        subject = str(claim.get("subject") or claim.get("claim") or "")
        location = str(claim.get("location") or "")
        target = f"{subject} @ {location}" if location else subject
        hint = str(claim.get("hint") or "")
        if status == "FALSIFIED":
            add(Action(
                _id("claim", target, str(claim.get("counterexample") or "")), "claim",
                target, "examine", P_CLAIM_FALSIFIED,
                "the code's own claim is falsified; certify its invariant to turn "
                "the counterexample into a sequence",
                str(claim.get("counterexample") or claim.get("evidence") or ""),
                hint=hint))
        elif status == "SURVIVED":
            add(Action(
                _id("claim", target, str(claim.get("blind_spot") or "")), "claim",
                target, "examine", P_CLAIM_SURVIVED,
                "the claim survived only within a bound; certify deeper to attack "
                "the blind spot",
                str(claim.get("blind_spot") or ""), hint=hint))
        else:
            add(Action(
                _id("claim", target, status), "claim", target, "examine",
                P_CLAIM_UNTESTABLE,
                "the claim was never actually tested; design a probe",
                str(claim.get("blind_spot") or status), hint=hint))

    for composition in compositions:
        caller = str(composition.get("caller") or "")
        callee = str(composition.get("callee") or "")
        if not caller or not callee:
            continue
        receivers = int(composition.get("receivers") or 0)
        add(Action(
            _id("protocol", f"{caller} -> {callee}"), "protocol",
            f"{caller} -> {callee}", "compose", P_COMPOSITION,
            "a call leaves this contract for a contract in the tree; only the "
            "composition moves the callee's state, a single-contract search cannot",
            f"{receivers} receiver(s) of this type" if receivers else ""))

    for flow in flows:
        if flow.get("guarded"):
            continue
        contract = str(flow.get("contract") or "")
        func = str(flow.get("function") or flow.get("sink") or "")
        target = f"{contract}.{func}" if contract and func else func
        sink = str(flow.get("sink_kind") or "")
        sink_name = str(flow.get("sink") or "").split("[", 1)[0].split(".", 1)[0].lower()
        if sink_name in ("owner", "admin", "admins", "authority", "governance"):
            hint = "authorization:"
        elif sink in _CONSERVATION_SINKS:
            hint = "conservation:"
        else:
            hint = "authorization:"
        add(Action(
            _id("flow", target, str(flow.get("sink") or "")), "flow", target,
            "trace", P_FLOW_UNGUARDED,
            "unprivileged input reaches a sensitive sink with no guard; certify the "
            "invariant it can break",
            f"{flow.get('source', '')} -> {flow.get('sink', '')}", hint=hint))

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
                "an unguarded entry point moves value; certify conservation on it",
                str(fn.get("detail") or ""), hint="conservation:"))
        elif fn.get("unguarded") and (fn.get("has_arithmetic")
                                      or fn.get("has_external_call")):
            add(Action(
                _id("function", target), "function", target, "examine",
                P_FUNCTION_SURFACE,
                "an unguarded entry point has arithmetic or an external call; "
                "certify authorization on it",
                str(fn.get("detail") or ""), hint="authorization:"))

    actions.sort(key=lambda a: (-a.priority, a.kind, a.target))
    return actions


__all__ = ["Action", "plan", "P_WITNESS", "P_CLAIM_FALSIFIED", "P_FLOW_UNGUARDED",
           "P_CHAIN", "P_CLAIM_SURVIVED", "P_PRIMITIVE", "P_FUNCTION_VALUE",
           "P_FUNCTION_SURFACE", "P_CLAIM_UNTESTABLE"]
