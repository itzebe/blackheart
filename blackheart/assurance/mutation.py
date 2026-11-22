"""Mutation-test the invariant set, not just the target.

A clean bounded search means little when the property could never fail. This
module applies small semantic mutations after each successful operation and asks
the certifier whether any invariant catches the mutated state:

* ``CAUGHT`` -- the invariant failed on the mutant, so it is sensitive to that
  class of change;
* ``SURVIVED`` -- no invariant noticed, so a clean result is weak evidence;
* ``ERROR`` -- the mutation could not be applied or certified.

The audit is deliberately about oracle strength. It does not claim the original
target is correct, and a survivor is a warning about the invariant, not a bug.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from ..discovery.certify import certify_exhaustive
from ..invariants.engine import InvariantSpec, OpSpec, PureState, Target

STATUSES = ("CAUGHT", "SURVIVED", "ERROR")


@dataclass(frozen=True)
class Mutation:
    name: str
    description: str
    apply: Callable[[Any], None]

    def to_dict(self) -> dict:
        return {"name": self.name, "description": self.description}


@dataclass
class MutationFinding:
    mutation: str
    status: str
    invariant_id: str = ""
    witness: list[dict] = field(default_factory=list)
    reason: str = ""

    def to_dict(self) -> dict:
        return {"mutation": self.mutation, "status": self.status,
                "invariant_id": self.invariant_id, "witness": list(self.witness),
                "reason": self.reason}


@dataclass
class MutationAudit:
    findings: list[MutationFinding] = field(default_factory=list)
    reason: str = ""

    @property
    def weak(self) -> list[MutationFinding]:
        return [f for f in self.findings if f.status == "SURVIVED"]

    @property
    def trustworthy(self) -> bool:
        return bool(self.findings) and not self.weak

    def to_dict(self) -> dict:
        return {"findings": [f.to_dict() for f in self.findings],
                "weak": [f.mutation for f in self.weak],
                "trustworthy": self.trustworthy, "reason": self.reason}


def _numeric_slots(state: Any, prefix: tuple = ()) -> list[tuple[tuple, int]]:
    out: list[tuple[tuple, int]] = []
    if isinstance(state, dict):
        for key, value in state.items():
            if isinstance(value, bool):
                continue
            if isinstance(value, int):
                out.append((prefix + (key,), value))
            elif isinstance(value, (dict, list)):
                out.extend(_numeric_slots(value, prefix + (key,)))
    elif isinstance(state, list):
        for index, value in enumerate(state):
            if isinstance(value, int) and not isinstance(value, bool):
                out.append((prefix + (index,), value))
            elif isinstance(value, (dict, list)):
                out.extend(_numeric_slots(value, prefix + (index,)))
    return out


def _get(state: Any, path: tuple) -> Any:
    for key in path:
        state = state[key]
    return state


def _set(state: Any, path: tuple, value: int) -> None:
    for key in path[:-1]:
        state = state[key]
    state[path[-1]] = value


def _first(state: Any) -> Optional[tuple]:
    slots = _numeric_slots(state)
    return slots[0][0] if slots else None


def increment_first(state: Any) -> None:
    path = _first(state)
    if path is not None:
        _set(state, path, _get(state, path) + 1)


def zero_first(state: Any) -> None:
    path = _first(state)
    if path is not None:
        _set(state, path, 0)


DEFAULT_MUTATIONS = (
    Mutation("increment-first-numeric", "add one to the first numeric field",
             increment_first),
    Mutation("zero-first-numeric", "set the first numeric field to zero", zero_first),
)


class MutantTarget(Target, PureState):
    """Delegate to ``target``, then apply a mutation to the resulting state."""

    def __init__(self, target: Target, mutation: Mutation) -> None:
        self.target = target
        self.mutation = mutation
        self.name = f"mutant:{getattr(target, 'name', 'target')}:{mutation.name}"

    def reset(self) -> Any:
        return self.target.reset()

    def ops(self) -> list[OpSpec]:
        return self.target.ops()

    def invariants(self) -> list[InvariantSpec]:
        return self.target.invariants()

    def snapshot(self, state: Any) -> dict:
        return self.target.snapshot(state)

    def step(self, state: Any, op_name: str, actor: str, params: dict[str, Any]) -> None:
        self.target.step(state, op_name, actor, params)
        self.mutation.apply(state)


def audit_mutations(
    target: Target,
    *,
    mutations: tuple[Mutation, ...] = DEFAULT_MUTATIONS,
    max_depth: int = 2,
) -> MutationAudit:
    """Certify each mutant; a mutation no invariant catches is a weak oracle."""
    findings: list[MutationFinding] = []
    for mutation in mutations:
        mutant = MutantTarget(target, mutation)
        try:
            cert = certify_exhaustive(mutant, max_depth=max_depth)
        except Exception as exc:  # noqa: BLE001 -- an audit failure is named
            findings.append(MutationFinding(mutation.name, "ERROR", reason=str(exc)))
            continue
        if cert.proven:
            findings.append(MutationFinding(
                mutation.name, "CAUGHT", cert.invariant_id,
                [s.to_dict() for s in cert.witness],
                "an invariant caught the mutated state",
            ))
        else:
            findings.append(MutationFinding(
                mutation.name, "SURVIVED", reason=(
                    f"no invariant caught the mutation within depth {max_depth}; "
                    "the clean result is weak evidence"),
            ))
    return MutationAudit(findings)
