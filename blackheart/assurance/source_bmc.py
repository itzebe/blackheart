"""Bridge a source target's derived invariants to the SMT escalation.

:mod:`blackheart.assurance.bmc` solves a deep witness over a *declarative*
``SymOp``/``Expr`` model. A source target's invariants are Python predicates, so
this module bridges only the family whose predicate is a sum: the synthesiser's
``conservation:<ledger>-<total>`` ("the ledger sums to the total"). It builds the
same relation as ``Expr`` over the actors' concrete ledger keys (the symbolic
layer's ``balances[attacker]``), runs :func:`bmc` deeper than the certifier, and
then **replays** every symbolic witness on the concrete target. A witness is
accepted only when the concrete target's own predicate breaks on the replayed
sequence -- so an approximate symbolic relation can never produce a false
positive: it can only miss one (which is reported as not-found, never as clean).

A family it cannot express is ``UNSUPPORTED`` with the reason, never guessed.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Optional

from ..symbolic.executor import from_op_models
from ..symbolic.expr import Bin, Const, Expr, Var, eq
from .bmc import SAT, UNKNOWN, UNSAT, TRUNCATED, bmc

UNSUPPORTED = "UNSUPPORTED"
ACTORS = ("attacker", "victim")


@dataclass(frozen=True)
class SourceBmcResult:
    """The escalation over one source target, with the bound and the replay."""

    verdict: str
    invariant_id: str = ""
    depth: int = 0
    solver: str = "builtin"
    witness: Optional[dict] = None
    replayed: bool = False
    reason: str = ""
    bound: dict = field(default_factory=dict)

    @property
    def found(self) -> bool:
        return self.verdict == SAT and self.replayed

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "invariant_id": self.invariant_id,
            "depth": self.depth,
            "solver": self.solver,
            "witness": dict(self.witness) if self.witness else None,
            "replayed": self.replayed,
            "reason": self.reason,
            "bound": dict(self.bound),
        }

    def line(self) -> str:
        parts = [f"source-bmc {self.verdict}"
                 + (f" {self.invariant_id}" if self.invariant_id else "")
                 + f" at depth {self.depth} (solver={self.solver}"
                 + (", replayed" if self.replayed else "") + ")"]
        if self.witness:
            steps = " -> ".join(f"{s['action']}({s['actor']})"
                                for s in self.witness.get("steps", ()))
            parts.append(f"witness: {steps}")
        if self.reason:
            parts.append(self.reason)
        return "; ".join(parts)


def _sum(exprs: list[Expr]) -> Expr:
    total: Expr = Const(0)
    for expr in exprs:
        total = Bin("+", total, expr)
    return total


def _conservation_expr(inv_id: str, actors: tuple[str, ...]) -> Optional[Expr]:
    """``conservation:<ledger>-<total>`` -> ``sum(ledger[actor]) == total``.

    The symbolic state keys a mapping write as ``ledger[<actor>]`` (the concrete
    model's key), so the relation is built over exactly those keys and never a
    name the model did not bind.
    """
    if not inv_id.startswith("conservation:"):
        return None
    body = inv_id.split(":", 1)[1]
    mapping, sep, total = body.rpartition("-")
    if not sep or not mapping or not total:
        return None
    if any(ch in mapping + total for ch in "[](). "):
        return None
    return eq(_sum([Var(f"{mapping}[{a}]") for a in actors]), Var(total))


def symbolic_invariants(target: Any,
                        actors: tuple[str, ...] = ACTORS) -> list[tuple[str, Expr]]:
    """The conservation invariants this bridge can express, as ``(id, Expr)``."""
    found: list[tuple[str, Expr]] = []
    for inv in target.invariants():
        expr = _conservation_expr(str(inv.inv_id), actors)
        if expr is not None:
            found.append((inv.inv_id, expr))
    return found


def _initial_scalars(target: Any) -> dict[str, int]:
    state = target.reset()
    return {str(k): int(v) for k, v in state.items()
            if isinstance(v, int) and not isinstance(v, bool)}


def _domains(target: Any) -> dict[str, tuple[int, int]]:
    domains: dict[str, tuple[int, int]] = {}
    for spec in target.ops():
        for name, values in (getattr(spec, "param_domain", {}) or {}).items():
            ints = [v for v in values
                    if isinstance(v, int) and not isinstance(v, bool)]
            if not ints:
                continue
            lo, hi = min(ints), max(ints)
            if name in domains:
                lo, hi = min(lo, domains[name][0]), max(hi, domains[name][1])
            domains[name] = (lo, hi)
    return domains


def _named_op_models(target: Any) -> list[tuple[str, Any]]:
    """``(action_name, model)`` for every op, namespaced when the target composes.

    A single-contract target names its operations bare; a composed protocol names
    them ``Contract.op``. The symbolic layer keys an operation by its model name,
    so a composed model is renamed to the name the target's own ``step`` accepts.
    """
    getter = getattr(target, "op_models", None)
    if callable(getter):
        return [(model.name, model) for model in getter()]
    named: list[tuple[str, Any]] = []
    lookup = getattr(target, "op_model", None)
    if not callable(lookup):
        return named
    for spec in target.ops():
        name = str(getattr(spec, "name", ""))
        model = lookup(name)
        if model is None:
            continue
        if getattr(model, "name", name) != name:
            model = copy.copy(model)
            model.name = name
        named.append((name, model))
    return named


def _steps(sequence: list[str], assignment: dict[str, int],
           op_models: Any) -> list[dict]:
    if op_models and isinstance(op_models[0], tuple):
        by_name = dict(op_models)
    else:
        by_name = {model.name: model for model in op_models}
    out: list[dict] = []
    for index, raw in enumerate(sequence):
        guard_false = "!guard" in raw
        head, _sep, actor = raw.partition("(")
        base = head[:-len("!guard")] if head.endswith("!guard") else head
        model = by_name.get(base)
        params = {p: assignment[p] for p in (getattr(model, "params", ()) or ())
                  if p in assignment}
        out.append({"index": index, "actor": actor.rstrip(")"), "action": base,
                    "params": params, "_guard_false": guard_false})
    return out


def _step_ok(target: Any, state: dict, step: dict) -> bool:
    """Whether one replayed step completed, for both target shapes.

    ``SynthesizedTarget.step`` returns a bool; ``ProtocolTarget.step`` returns
    ``None`` and records the outcome on ``last_outcome``.
    """
    ok = target.step(state, step["action"], step["actor"], dict(step["params"]))
    if ok is not None:
        return bool(ok)
    return getattr(target, "last_outcome", None) == "COMPLETED"


def _replay(target: Any, steps: list[dict]) -> Optional[str]:
    """Re-run ``steps`` on the concrete target; return the invariant it breaks.

    A guard-false step must still be refused by the concrete model (a divergence
    is rejected), and a step that reverts invalidates the witness. The state is
    rolled back per step, as the certifier does, so a partial-then-revert step
    cannot leak a write.
    """
    state = target.reset()
    for step in steps:
        trial = copy.deepcopy(state)
        ok = _step_ok(target, trial, step)
        if step.get("_guard_false"):
            if ok:
                return None
        elif not ok:
            return None
        else:
            state = trial
    for inv in target.invariants():
        if inv.evaluate(state) is False:
            return inv.inv_id
    return None


def escalate(target: Any, *, depth: int, actors: tuple[str, ...] = ACTORS,
             max_paths: int = 200_000,
             time_budget: Optional[float] = None) -> SourceBmcResult:
    """Run the deep SMT search over ``target``'s conservation invariants.

    A ``SAT`` is accepted only with a replay on the concrete target; a symbolic
    witness that does not replay is a miss (never a finding), and a bounded miss
    is never read as clean.
    """
    # The invariant check is cheap and the operation build is not: a target the
    # bridge cannot express must be refused before its ops are converted.
    invs = symbolic_invariants(target, actors)
    if not invs:
        return SourceBmcResult(
            verdict=UNSUPPORTED, depth=depth,
            reason=("no conservation invariant this bridge can express; only "
                    "sum(<ledger>) == <total> is bridged, never guessed"),
        )
    named = _named_op_models(target)
    op_models = tuple(model for _, model in named)
    ops, unsupported = from_op_models(op_models, actors=actors)
    if not ops:
        return SourceBmcResult(
            verdict=UNSUPPORTED, depth=depth,
            reason="; ".join(unsupported) or "no operation could be modelled symbolically",
        )
    domains = _domains(target)
    initial = _initial_scalars(target)
    best: Optional[SourceBmcResult] = None
    import time as _time
    deadline = (_time.monotonic() + float(time_budget)) if time_budget else None
    for inv_id, expr in invs:
        result = bmc(ops, expr, domains=domains, initial=initial,
                     depth=depth, max_paths=max_paths, deadline=deadline)
        if result.verdict == SAT and result.witness:
            steps = _steps(result.witness["sequence"], result.witness["assignment"],
                           named)
            broken = _replay(target, steps)
            if broken:
                clean_steps = [{k: v for k, v in s.items() if not k.startswith("_")}
                               for s in steps]
                return SourceBmcResult(
                    verdict=SAT, invariant_id=broken, depth=depth,
                    solver=result.solver,
                    witness={"steps": clean_steps,
                             "assignment": dict(result.witness["assignment"])},
                    replayed=True,
                    reason="the symbolic witness replays on the concrete target",
                    bound=result.bound,
                )
            best = SourceBmcResult(
                verdict=UNKNOWN, invariant_id=inv_id, depth=depth,
                solver=result.solver,
                reason=("the symbolic witness did not break the concrete invariant "
                        "on replay; recorded as a miss, never a finding"),
                bound=result.bound,
            )
            continue
        if best is None or (best.verdict == UNSAT and result.verdict in (TRUNCATED, UNKNOWN)):
            best = SourceBmcResult(
                verdict=result.verdict, invariant_id=inv_id, depth=depth,
                solver=result.solver, reason=result.reason, bound=result.bound,
            )
    return best or SourceBmcResult(
        verdict=UNKNOWN, depth=depth,
        reason="the symbolic search reached no decision; not a negative",
    )
