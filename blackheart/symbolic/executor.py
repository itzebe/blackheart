"""Bounded symbolic execution over declarative operations.

An operation is a list of guards and scalar effects. Execution explores both the
guard-taken and guard-failed branch, inlines the symbolic state into the guards
and the invariant, and asks :mod:`blackheart.symbolic.solver` whether a violation
is reachable. A path is pruned only when the solver proves it infeasible; an
``UNKNOWN`` is counted and kept, never treated as safe.

The converter :func:`from_op_models` reads the same ``OpModel`` the ingest
synthesiser builds, so the symbolic and concrete paths reason about one model.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from .expr import Bin, Const, Expr, Not, Var, and_, not_, subst
from .solver import solve


@dataclass(frozen=True)
class SymOp:
    name: str
    guards: tuple[Expr, ...] = ()
    #: ``(kind, target, value)`` with kind in ``assign | add | sub``.
    effects: tuple[tuple[str, str, Expr], ...] = ()
    actors: tuple[str, ...] = ("attacker", "victim")


@dataclass
class Violation:
    sequence: list[str]
    assignment: dict[str, int]
    reason: str

    def to_dict(self) -> dict:
        return {"sequence": list(self.sequence), "assignment": dict(self.assignment),
                "reason": self.reason}


@dataclass
class SymbolicResult:
    violations: list[Violation] = field(default_factory=list)
    paths: int = 0
    pruned: int = 0
    unknown: int = 0
    exhausted: bool = True
    bound: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "violations": [v.to_dict() for v in self.violations],
            "paths": self.paths, "pruned": self.pruned, "unknown": self.unknown,
            "exhausted": self.exhausted, "bound": dict(self.bound),
        }


def _and_all(exprs: Iterable[Expr]) -> Expr:
    exprs = list(exprs)
    if not exprs:
        return Const(True)
    out = exprs[0]
    for e in exprs[1:]:
        out = and_(out, e)
    return out


def _apply(state: dict[str, Expr], op: SymOp, actor: str) -> dict[str, Expr]:
    new = dict(state)
    for kind, target, value in op.effects:
        v = subst(value, {"sender": Const(actor)})
        if kind == "assign":
            new[target] = v
        elif kind == "add":
            new[target] = Bin("+", new.get(target, Const(0)), v)
        elif kind == "sub":
            new[target] = Bin("-", new.get(target, Const(0)), v)
    return new


def _state_vars(ops: Iterable[SymOp], invariant: Expr) -> set[str]:
    from .expr import free_vars

    names = set(free_vars(invariant))
    for op in ops:
        for _, target, value in op.effects:
            names.add(target)
            names |= free_vars(value)
    return names


def execute(
    ops: Iterable[SymOp],
    *,
    invariant: Expr,
    domains: dict[str, tuple[int, int]],
    initial: Optional[dict[str, int]] = None,
    max_depth: int = 3,
    max_paths: int = 500,
) -> SymbolicResult:
    """Explore symbolic paths up to ``max_depth``; a SAT witness is a violation."""
    ops = list(ops)
    result = SymbolicResult(bound={"max_depth": max_depth, "max_paths": max_paths})
    state_names = _state_vars(ops, invariant) - set(domains)
    state: dict[str, Expr] = {
        name: Const((initial or {}).get(name, 0)) for name in sorted(state_names)
    }

    def walk(current: dict[str, Expr], constraints: list[Expr], path: list[str], depth: int) -> None:
        if depth >= max_depth or result.paths >= max_paths:
            if result.paths >= max_paths:
                result.exhausted = False
            return
        for op in ops:
            for actor in op.actors:
                result.paths += 1
                if result.paths > max_paths:
                    result.exhausted = False
                    return
                guards = [subst(subst(g, {"sender": Const(actor)}), current) for g in op.guards]
                taken = constraints + guards
                decision = solve(taken, domains)
                if decision.status == "UNSAT":
                    result.pruned += 1
                else:
                    new_state = _apply(current, op, actor)
                    bad = not_(subst(invariant, new_state))
                    check = solve(taken + [bad], domains)
                    if check.sat:
                        result.violations.append(
                            Violation(path + [f"{op.name}({actor})"], check.assignment,
                                      "a concrete input reaches an invariant violation"))
                    elif check.status == "UNKNOWN":
                        result.unknown += 1
                    if check.status != "SAT":
                        walk(new_state, taken, path + [f"{op.name}({actor})"], depth + 1)

                if guards:
                    failed = constraints + [not_(_and_all(guards))]
                    if solve(failed, domains).status != "UNSAT":
                        walk(current, failed, path + [f"{op.name}!guard({actor})"], depth + 1)

    walk(state, [], [], 0)
    return result


# --------------------------------------------------------------------------- #
# Bridge from the ingest synthesiser's OpModel
# --------------------------------------------------------------------------- #

def _convert(node: tuple) -> Expr:
    kind = node[0]
    if kind == "num":
        return Const(node[1])
    if kind == "sender":
        return Var("sender")
    if kind == "id":
        return Var(node[1])
    if kind == "not":
        return Not(_convert(node[1]))
    if kind == "neg":
        from .expr import Neg
        return Neg(_convert(node[1]))
    if kind == "bin":
        return Bin(node[1], _convert(node[2]), _convert(node[3]))
    if kind == "index":
        index = _convert(node[2])
        if isinstance(index, Const):
            return Var(f"{node[1]}[{index.value}]")
        raise ValueError("a symbolic mapping index is outside the modelled subset")
    raise ValueError(f"unsupported expression node {node!r}")


def from_op_models(
    op_models: Iterable[Any],
    *,
    domains: Optional[dict[str, tuple[int, int]]] = None,
    actors: tuple[str, ...] = ("attacker", "victim"),
) -> tuple[list[SymOp], list[str]]:
    """Convert modelled ``OpModel``s to :class:`SymOp`s.

    Returns ``(ops, unsupported)``. An operation with an unmodelled statement or a
    symbolic mapping index is skipped and named in ``unsupported`` -- it is never
    half-simulated.
    """
    ops: list[SymOp] = []
    unsupported: list[str] = []
    for model in op_models:
        if not getattr(model, "modelled", True):
            unsupported.append(f"{model.name}: unmodelled statement(s)")
            continue
        try:
            guards = tuple(_convert(g) for g in model.guards)
            effects = []
            for effect in model.effects:
                if effect.index is not None:
                    raise ValueError("mapping write")
                effects.append((effect.kind, effect.target, _convert(effect.value)))
        except ValueError as exc:
            unsupported.append(f"{model.name}: {exc}")
            continue
        ops.append(SymOp(name=model.name, guards=guards,
                         effects=tuple(effects), actors=tuple(actors)))
    return ops, unsupported
