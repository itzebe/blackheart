"""SMT-backed escalation: *solve* a deep witness instead of enumerating to it.

The bounded-exhaustive certifier enumerates every sequence up to a depth over the
declared alphabet; its cost is ``branching ** depth``, so a bug that needs twelve
ordered steps is out of reach at depth six however large the sequence budget is.
This module runs the repository's existing symbolic executor
(:func:`blackheart.symbolic.executor.execute`) at a *deeper* bound. It keeps
numeric inputs symbolic and asks the solver at every guard, so it does not pay
``branching ** depth`` in the same way, and it is the layer that can reach the
depth the enumeration cannot.

It adds no solver and no model: it composes ``execute`` (which already decides
guards through :mod:`blackheart.symbolic.smt` when Z3 is installed and
re-evaluates a ``SAT`` model against every constraint and declared domain before
believing it) and turns its result into one honest verdict:

* ``SAT`` only with a witness ``execute`` actually found (a concrete assignment
  that breaks the invariant),
* ``TRUNCATED`` when the path budget stopped the search -- a next action, never a
  negative,
* ``UNKNOWN`` when a guard decision could not be made -- never rendered as safe,
* ``UNSAT`` only when the search completed within the bound, made no ``UNKNOWN``
  decision, and found nothing: "no counterexample within this depth and these
  domains", a bounded claim that prints its bound.

The honest limit: this is a model-level symbolic search over the declarative
``SymOp``/``Expr`` layer. Mapping an arbitrary source target's *Python*
invariant predicates to ``Expr`` is the bridge that is not built here; this
module is the engine that bridge will drive.
"""

from __future__ import annotations

import time

from dataclasses import dataclass, field
from typing import Any, Iterable, Optional, Sequence

from ..symbolic.executor import SymOp, execute
from ..symbolic.expr import Expr

SAT = "SAT"
UNSAT = "UNSAT"
UNKNOWN = "UNKNOWN"
TRUNCATED = "TRUNCATED"


@dataclass(frozen=True)
class BmcResult:
    """One deep-symbolic verdict, with the witness and the bound it was found in."""

    verdict: str
    depth: int
    paths: int = 0
    solver: str = "builtin"
    witness: Optional[dict] = None
    reason: str = ""
    bound: dict = field(default_factory=dict)

    @property
    def found(self) -> bool:
        return self.verdict == SAT

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "depth": self.depth,
            "paths": self.paths,
            "solver": self.solver,
            "witness": dict(self.witness) if self.witness else None,
            "reason": self.reason,
            "bound": dict(self.bound),
        }

    def line(self) -> str:
        parts = [f"bmc {self.verdict} at depth {self.depth} "
                 f"({self.paths} path(s), solver={self.solver})"]
        if self.witness:
            steps = " -> ".join(self.witness.get("sequence", ()))
            parts.append(f"witness: {steps}; inputs: {self.witness.get('assignment', {})}")
        if self.reason:
            parts.append(self.reason)
        return "; ".join(parts)


def bmc(
    ops: Iterable[SymOp],
    invariant: Expr,
    *,
    domains: dict[str, tuple[int, int]],
    initial: Optional[dict[str, int]] = None,
    depth: int,
    max_paths: int = 200_000,
    deadline: Optional[float] = None,
    script: Optional[Sequence[str]] = None,
) -> BmcResult:
    """Run the symbolic executor at ``depth`` and return one honest verdict.

    ``depth`` is the escalation: pass a bound *greater* than the certifier's, so a
    bug that needs more ordered steps than enumeration can afford is reachable.
    """
    result = execute(
        ops,
        invariant=invariant,
        domains=domains,
        initial=initial,
        max_depth=depth,
        max_paths=max_paths,
        deadline=deadline,
        script=script,
    )
    stopped_by = None
    if not result.exhausted:
        # Which bound stopped it decides the next action: a path budget is raised,
        # a wall clock is extended. Reading a deadline expiry as a path truncation
        # sends the operator to the wrong knob.
        expired = (deadline is not None
                   and result.paths < max_paths
                   and time.monotonic() >= deadline)
        stopped_by = "deadline" if expired else "paths"
    bound = {"max_depth": depth, "max_paths": max_paths,
             "deadline": deadline, "stopped_by": stopped_by,
             "script": list(script) if script else None,
             "paths": result.paths, "pruned": result.pruned,
             "exhausted": result.exhausted, "solver": result.solver,
             "unsupported": list(result.unsupported)}
    if result.violations:
        # The shortest witness is the most useful, and the one a replay should
        # re-check; ``execute`` accepted it only with a re-evaluated SAT model.
        best = min(result.violations, key=lambda v: len(v.sequence))
        return BmcResult(
            verdict=SAT, depth=depth, paths=result.paths,
            solver=result.solver,
            witness={"sequence": list(best.sequence),
                     "assignment": dict(best.assignment),
                     "bindings": [dict(b) for b in best.bindings]},
            reason=best.reason, bound=bound,
        )
    if not result.exhausted:
        stopped = ("the wall-clock deadline stopped the search"
                   if stopped_by == "deadline" else
                   f"the path budget ({max_paths}) stopped the search")
        return BmcResult(
            verdict=TRUNCATED, depth=depth, paths=result.paths,
            solver=result.solver,
            reason=(f"{stopped} before depth {depth}; a wider bound or more time "
                    f"is a next action, not a negative"), bound=bound,
        )
    if result.unsupported:
        # A path the symbolic layer could not apply was never explored, so the
        # walk's silence about it is not evidence about it. Reporting UNSAT here
        # was a vacuous clean; the construct is named instead.
        named = "; ".join(result.unsupported[:3])
        return BmcResult(
            verdict=TRUNCATED, depth=depth, paths=result.paths,
            solver=result.solver,
            reason=(f"{len(result.unsupported)} path(s) hit a construct the "
                    f"symbolic layer cannot model ({named}); an unexplored path "
                    f"is not a proof"), bound=bound,
        )
    if result.unknown:
        return BmcResult(
            verdict=UNKNOWN, depth=depth, paths=result.paths,
            solver=result.solver,
            reason=(f"{result.unknown} guard decision(s) were UNKNOWN"
                    + (f" (first: {result.unknown_guards[0]})"
                       if getattr(result, "unknown_guards", None) else "")
                    + "; an "
                    f"undecided path is not a proof"), bound=bound,
        )
    return BmcResult(
        verdict=UNSAT, depth=depth, paths=result.paths, solver=result.solver,
        reason=(f"no counterexample within depth {depth} over the declared "
                f"domains (a bounded claim, not a proof of safety)"),
        bound=bound,
    )


# --------------------------------------------------------------------------- #
# A declarative spec, so the escalation is reachable from the CLI
# --------------------------------------------------------------------------- #

def _expr(node: Any) -> Expr:
    """Parse a small JSON expression into the symbolic ``Expr`` layer."""
    from ..symbolic.expr import (
        Bin, Const, Index, Neg, Var, eq, ge, gt, le, lt, ne, not_,
    )

    if isinstance(node, bool):
        return Const(int(node))
    if isinstance(node, int):
        return Const(node)
    if isinstance(node, str):
        return Var(node)
    if not isinstance(node, list) or not node:
        raise ValueError(f"not an expression: {node!r}")
    head = str(node[0])
    if head == "const":
        return Const(int(node[1]))
    if head == "var":
        return Var(str(node[1]))
    if head == "bin":
        return Bin(str(node[1]), _expr(node[2]), _expr(node[3]))
    if head == "index":
        return Index(str(node[1]), _expr(node[2]))
    if head == "not":
        return not_(_expr(node[1]))
    if head == "neg":
        return Neg(_expr(node[1]))
    compare = {"le": le, "lt": lt, "ge": ge, "gt": gt, "eq": eq, "ne": ne}
    if head in compare:
        return compare[head](_expr(node[1]), _expr(node[2]))
    raise ValueError(f"unknown expression operator {head!r}")


def spec_from_dict(payload: dict) -> tuple[list[SymOp], Expr,
                                           dict[str, tuple[int, int]],
                                           dict[str, int]]:
    """Build ``(ops, invariant, domains, initial)`` from a declarative JSON spec.

    The spec is data, so a pipeline can emit it and the escalation stays the same.
    An unreadable expression or effect is raised, never guessed.
    """
    if not isinstance(payload, dict):
        raise ValueError("a bmc spec must be a JSON object")
    initial = {str(k): int(v) for k, v in (payload.get("initial") or {}).items()}
    domains = {str(k): (int(v[0]), int(v[1]))
               for k, v in (payload.get("domains") or {}).items()}
    ops: list[SymOp] = []
    for raw in payload.get("ops") or ():
        effects: list[tuple] = []
        for effect in raw.get("effects") or ():
            kind = str(effect[0])
            target = "" if len(effect) < 2 or effect[1] is None else str(effect[1])
            value = _expr(effect[2])
            index = (_expr(effect[3]) if len(effect) > 3 and effect[3] is not None
                     else None)
            condition = (_expr(effect[4]) if len(effect) > 4 and effect[4] is not None
                         else None)
            item: tuple = (kind, target, value)
            if index is not None or condition is not None:
                item = (kind, target, value, index, condition)
            effects.append(item)
        ops.append(SymOp(
            name=str(raw["name"]), effects=tuple(effects),
            actors=tuple(raw.get("actors") or ("attacker",)),
            params=tuple(raw.get("params") or ()),
        ))
    if "invariant" not in payload:
        raise ValueError("a bmc spec needs an invariant")
    return ops, _expr(payload["invariant"]), domains, initial


def load_spec(path: Any) -> tuple[list[SymOp], Expr,
                                  dict[str, tuple[int, int]], dict[str, int]]:
    """Read a JSON bmc spec from ``path`` and build the symbolic inputs."""
    import json
    from pathlib import Path

    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    return spec_from_dict(payload)
