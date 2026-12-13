"""A bounded property oracle over the bytecode symbolic explorer.

A property is an invariant a run must preserve. The oracle reports ``VIOLATED``
only when a *feasible* completed path reaches a state that breaks it, and it
returns a concrete witness. Otherwise it returns one of:

* ``HOLDS_WITHIN_BOUND`` -- every completed path preserves the property and no
  path was truncated or halted unmodelled. This is a *bounded* result, never a
  proof of safety.
* ``INCOMPLETE`` -- some path halted at an opcode the engine does not model, so
  a violation could exist past that point; we refuse to claim the property holds.
* ``TRUNCATED`` -- the path budget ran out before the exploration finished.

A violation is a witness, not a finding: it must be reproduced on a real
deployment before it means anything.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .evm import EvmExploration, EvmPath, _solve
from .expr import Const, Expr, eval_expr, ne

#: A path that ended in one of these states is a *completed* execution. Any
#: other halt (unsupported opcode, step limit, invalid jump, ...) is partial and
#: cannot prove a property.
_COMPLETE_HALTS = frozenset({"stop", "return", "revert"})


@dataclass
class PropertyResult:
    status: str                      # VIOLATED | HOLDS_WITHIN_BOUND | INCOMPLETE | TRUNCATED
    property: str
    witness: Optional[dict[str, Any]] = None
    detail: str = ""
    bound: dict[str, Any] = field(default_factory=dict)

    @property
    def violated(self) -> bool:
        return self.status == "VIOLATED"

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "property": self.property,
            "witness": self.witness,
            "detail": self.detail,
            "bound": self.bound,
        }


def parse_property(spec: str) -> tuple:
    """Parse a property spec into a tagged tuple.

    Supported forms::

        storage-unchanged:<slot>            the slot must stay zero
        storage-equals:<slot>:<value>       the slot must equal ``value``
        no-revert                           the call must not revert
        revert                              the call must revert
    """
    parts = spec.split(":")
    kind = parts[0]
    try:
        if kind == "storage-unchanged" and len(parts) == 2:
            return ("storage-unchanged", int(parts[1], 0))
        if kind == "storage-equals" and len(parts) == 3:
            return ("storage-equals", int(parts[1], 0), int(parts[2], 0))
        if kind in ("no-revert", "revert") and len(parts) == 1:
            return (kind,)
    except ValueError as exc:  # noqa: PERF203 -- one parse path
        raise ValueError(f"bad property {spec!r}: {exc}") from exc
    raise ValueError(
        f"bad property {spec!r}; use storage-unchanged:<slot>, "
        f"storage-equals:<slot>:<value>, no-revert or revert"
    )


def _slot_expr(path: EvmPath, slot: int) -> Expr:
    return path.storage.get(slot, Const(0))


def _check_path(path: EvmPath, prop: tuple,
                domains: dict[str, tuple[int, int]]) -> Optional[dict[str, Any]]:
    """Return a witness if this path can violate the property, else ``None``."""
    kind = prop[0]
    if kind in ("no-revert", "revert"):
        want_revert = kind == "revert"
        # A revert path violates "no-revert"; a non-revert path violates "revert".
        if bool(path.reverted) == want_revert:
            return None
        result = _solve(path.constraints, domains)
        if not result.sat:
            return None
        witness = dict(result.assignment)
        witness["_halt"] = path.halt
        witness["_pc"] = path.pc
        return witness

    slot = prop[1]
    value = _slot_expr(path, slot)
    expected = 0 if kind == "storage-unchanged" else prop[2]
    violation = ne(value, Const(expected))
    result = _solve(list(path.constraints) + [violation], domains)
    if not result.sat:
        return None
    witness = dict(result.assignment)
    witness["_halt"] = path.halt
    witness["_pc"] = path.pc
    try:
        witness[f"storage[{slot}]"] = eval_expr(value, result.assignment)
    except (KeyError, ValueError):
        witness[f"storage[{slot}]"] = repr(value)
    return witness


def check_property(exploration: EvmExploration, spec: str) -> PropertyResult:
    """Check ``spec`` against an exploration and return the honest verdict."""
    prop = parse_property(spec)
    bound = {
        "paths": len(exploration.paths),
        "domains": {k: list(v) for k, v in exploration.domains.items()},
        "solver": exploration.solver,
        "truncated": exploration.truncated,
        "unsupported": list(exploration.unsupported),
    }

    incomplete: list[str] = list(exploration.unsupported)
    for path in exploration.paths:
        if path.halt not in _COMPLETE_HALTS:
            incomplete.append(path.halt or "unknown")
            continue
        witness = _check_path(path, prop, exploration.domains)
        if witness is not None:
            return PropertyResult("VIOLATED", spec, witness=witness, bound=bound)

    if exploration.truncated:
        return PropertyResult(
            "TRUNCATED", spec,
            detail="path budget exhausted before the exploration finished",
            bound=bound,
        )
    if incomplete:
        return PropertyResult(
            "INCOMPLETE", spec,
            detail="unmodelled or partial paths: " + ", ".join(sorted(set(incomplete))),
            bound=bound,
        )
    return PropertyResult("HOLDS_WITHIN_BOUND", spec, bound=bound)
