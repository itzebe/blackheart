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

import builtins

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
    kind: str = ""
    slot: int = -1
    expected: int = 0

    @builtins.property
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


def _check_property(exploration: EvmExploration, spec: str) -> PropertyResult:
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


def check_property(exploration: EvmExploration, spec: str) -> PropertyResult:
    """Check ``spec`` and tag the result with the parsed kind/slot/expected."""
    result = _check_property(exploration, spec)
    prop = parse_property(spec)
    result.kind = prop[0]
    result.slot = prop[1] if len(prop) >= 2 else -1
    result.expected = prop[2] if len(prop) >= 3 else 0
    return result


@dataclass
class ReproductionResult:
    status: str                      # REPRODUCED | FAILED | NOT_VIOLATED | UNAVAILABLE
    property: str
    verdict: PropertyResult
    final_value: Optional[int] = None
    detail: str = ""
    layer: str = "local-evm"
    fork: Optional[dict] = None

    @builtins.property
    def reproduced(self) -> bool:
        return self.status == "REPRODUCED"

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "property": self.property,
            "final_value": self.final_value,
            "detail": self.detail,
            "layer": self.layer,
            "fork": self.fork,
            "verdict": self.verdict.to_dict(),
        }


def reproduce(exploration: EvmExploration, spec: str, code: bytes, *,
              initial_storage: Optional[dict[int, int]] = None,
              fork: bool = False) -> ReproductionResult:
    """Replay a VIOLATED witness on the local EVM and confirm the state change.

    A symbolic violation is a lead; replaying the witness through the concrete
    ``evmworld`` interpreter and reading the final slot turns it into REPRODUCED
    (the state actually changed) or FAILED (it did not). The caller and the seeded
    storage come from the witness, so the replay is the same execution.
    """
    verdict = check_property(exploration, spec)
    if verdict.status != "VIOLATED":
        return ReproductionResult("NOT_VIOLATED", spec, verdict)
    witness = dict(verdict.witness or {})
    try:
        from ..evm_fuzz import DEFAULT_ADDRESS, DEFAULT_CALLER, run_bytecode
        from .poc import calldata_from_witness
    except Exception as exc:  # pragma: no cover - import guard
        return ReproductionResult("UNAVAILABLE", spec, verdict, detail=str(exc))
    data = calldata_from_witness(witness)
    caller = int(witness.get("caller", DEFAULT_CALLER))
    result = run_bytecode(code, data, caller=caller, storage=initial_storage)
    if not result.succeeded:
        return ReproductionResult("FAILED", spec, verdict, detail=f"replay {result.halt}")
    account = result.world.accounts.get(DEFAULT_ADDRESS) if result.world else None
    final = account.storage.get(verdict.slot, 0) if account else 0
    if verdict.kind == "storage-unchanged":
        ok = final != 0
    else:
        ok = final != verdict.expected
    rep = ReproductionResult(
        "REPRODUCED" if ok else "FAILED", spec, verdict,
        final_value=final, detail=f"storage[{verdict.slot}]={final}",
    )
    if fork:
        try:
            from ..execution.route import run_routed

            routed = run_routed(code, data, prefer="anvil", caller=caller,
                                storage=initial_storage)
            succeeded = bool(routed.result.get("succeeded")) if isinstance(routed.result, dict) else False
            rep.fork = {
                "engine": routed.engine if routed.engine == "anvil" else "UNAVAILABLE",
                "reason": routed.reason,
                "succeeded": succeeded,
            }
        except Exception as exc:  # pragma: no cover - transport guard
            rep.fork = {"engine": "UNAVAILABLE", "reason": str(exc)}
    return rep


def sweep(code: bytes, selectors, spec: str, *, caller: Optional[int] = None,
          initial_storage: Optional[dict[int, int]] = None, **explore_kwargs) -> list[dict]:
    """Run the oracle for each function selector over one bytecode blob."""
    from .evm import explore

    if selectors is None:
        selectors = discover_selectors(code)
    rows: list[dict] = []
    for sel in selectors:
        inputs = {"cd0": (sel << 224, sel << 224)}
        if caller is not None:
            inputs["caller"] = (caller, caller)
        exploration = explore(code, inputs=inputs, initial_storage=initial_storage,
                              **explore_kwargs)
        row = check_property(exploration, spec).to_dict()
        row["selector"] = hex(sel)
        rows.append(row)
    return rows


def discover_selectors(code: bytes) -> list[int]:
    """Recover function selectors from a solc dispatcher (PUSH4 <sel> EQ)."""
    found: list[int] = []
    i, n = 0, len(code)
    while i < n:
        if code[i] == 0x63 and i + 5 <= n:
            if i + 5 < n and code[i + 5] == 0x14:  # PUSH4 <sel>; EQ
                sel = int.from_bytes(code[i + 1:i + 5], "big")
                if sel not in found:
                    found.append(sel)
            i += 5
            continue
        i += 1
    return found
