"""Bridge a source target's derived invariants to the SMT escalation.

:mod:`blackheart.assurance.bmc` solves a deep witness over a *declarative*
``SymOp``/``Expr`` model. A source target's invariants are Python predicates, so
this module bridges the families whose predicate is a **boolean relation over
state scalars and ledger sums**:

=========================  =============================================
``conservation:<m>-<t>``     ``sum(<m>[key]) == <t>``
``authorization:<slot>``     ``<slot> == <the deployment's value>``
``cap:<supply>-<cap>``       ``<supply> <= <cap>``
``ether:solvency:<m>``       ``__balance__ >= sum(<m>[key])``
``<c>:solvency:<m>-<T>``     ``<T>.balanceOf[<c>] >= sum(<c>.<m>[key])``
=========================  =============================================

A composed target (``ProtocolTarget``) keeps one state dict per contract while
the symbolic layer's state is flat, so every name is **namespaced** with the
contract it belongs to (``Bank.balanceOf``) before conversion -- without that a
two-contract model would silently merge the operands.

Three rules keep the answer honest, and each was a defect before it was a rule:

* A **witness is replayed** on the concrete target, and the invariant it breaks
  is the one the result reports. A symbolic witness that does not replay is a
  miss, never a finding, so an approximate relation can only miss a bug.
* A **relation that does not range over every modelled write is not exact**, and
  a negative over it is not a proof. A mapping keyed by a symbolic index, a key
  outside the spanned set, an operation with a call this layer cannot follow:
  each marks the run *partial*, and a partial run reports ``TRUNCATED`` with the
  construct named, never ``UNSAT``.
* A **bounded miss names the next bound**, so an operator gets an action instead
  of a wall.

A family outside the table is ``UNSUPPORTED`` with the reason and the family
named, never guessed at.
"""

from __future__ import annotations

import copy
import dataclasses
import time as _time
from dataclasses import dataclass, field
from typing import Any, Optional

from ..symbolic.executor import from_op_models
from ..symbolic.expr import Bin, Const, Expr, Var, eq, ge, le
from .bmc import SAT, UNKNOWN, UNSAT, TRUNCATED, bmc

UNSUPPORTED = "UNSUPPORTED"
ACTORS = ("attacker", "victim")
ETHER = "__balance__"

#: The families this bridge can express, in the order they are reported: an
#: asset or authority break is the more valuable witness.
FAMILIES = ("authorization", "solvency", "ether-solvency", "conservation", "cap")

DEFAULT_MAX_PATHS = 200_000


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
    #: The family of the invariant that broke, when one did.
    family: str = ""
    #: The invariant ids the bridge could express, and those it could not.
    bridged: tuple[str, ...] = ()
    unbridgeable: tuple[str, ...] = ()
    #: What a miss leaves to do next, as a command the operator can run.
    next_action: str = ""

    @property
    def found(self) -> bool:
        return self.verdict == SAT and self.replayed

    @property
    def exact(self) -> bool:
        """Whether a negative over this run would be a bounded claim at all."""
        return bool(self.bound.get("exact", False))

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
            "family": self.family,
            "bridged": list(self.bridged),
            "unbridgeable": list(self.unbridgeable),
            "next_action": self.next_action,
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
        if self.bridged:
            parts.append(f"bridged: {', '.join(self.bridged)}")
        if self.unbridgeable:
            parts.append(f"not bridged: {', '.join(self.unbridgeable)}")
        if self.reason:
            parts.append(self.reason)
        if self.next_action:
            parts.append(f"next: {self.next_action}")
        return "; ".join(parts)


# --------------------------------------------------------------------------- #
# The model layout: one scope per contract, namespaced
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class _Scope:
    """One contract's state and names, with the prefixes that keep it distinct.

    An invariant id names its contract with a colon (``Bank:solvency:...``)
    while a symbolic state key uses a dot (``Bank.balanceOf[attacker]``), so the
    two prefixes are kept apart rather than guessed from one another.
    """

    id_prefix: str
    key_prefix: str
    state: dict[str, Any]
    names: frozenset[str]
    params: frozenset[str]

    def key(self, name: str) -> str:
        return f"{self.key_prefix}{name}"

    @property
    def contract(self) -> str:
        return self.key_prefix.rstrip(".")


def _scope_of(id_prefix: str, key_prefix: str, target: Any,
              models: list[Any]) -> _Scope:
    try:
        state = dict(target.reset())
    except Exception:  # noqa: BLE001 -- a reset that raises has no state to read
        state = {}
    names = set(state)
    params: set[str] = set()
    for model in models:
        params |= set(getattr(model, "params", ()) or ())
        for effect in getattr(model, "effects", ()) or ():
            name = str(getattr(effect, "target", ""))
            if name:
                names.add(name)
    return _Scope(id_prefix=id_prefix, key_prefix=key_prefix, state=state,
                  names=frozenset(names), params=frozenset(params))


def _named_op_models(target: Any) -> list[tuple[str, Any]]:
    """``(action_name, model)`` for every op, namespaced when the target composes.

    A single-contract target names its operations bare; a composed protocol names
    them ``Contract.op``, which is the name the target's own ``step`` accepts.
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


def _scopes(target: Any, named: list[tuple[str, Any]]) -> dict[str, _Scope]:
    """The contract scopes, keyed by their invariant-id prefix (``""``: single)."""
    subs = getattr(target, "targets", None)
    if isinstance(subs, dict) and subs:
        out: dict[str, _Scope] = {}
        for contract, sub in subs.items():
            models = [model for name, model in named
                      if name.split(".", 1)[0] == contract]
            out[f"{contract}:"] = _scope_of(f"{contract}:", f"{contract}.",
                                            sub, models)
        return out
    return {"": _scope_of("", "", target, [model for _, model in named])}


def _prefix_node(node: Any, scope: _Scope) -> Any:
    """Rewrite a guard/expression node so every state name carries its contract."""
    if not isinstance(node, tuple) or not node:
        return node
    kind = node[0]
    if kind == "id":
        name = str(node[1])
        if name in scope.names and name not in scope.params:
            return ("id", scope.key(name))
        return node
    if kind == "index":
        return ("index", _prefix_node(node[1], scope), _prefix_node(node[2], scope))
    if kind == "bin":
        return ("bin", node[1], _prefix_node(node[2], scope),
                _prefix_node(node[3], scope))
    if kind in ("not", "neg"):
        return (kind, _prefix_node(node[1], scope))
    if kind == "member":
        return ("member", _prefix_node(node[1], scope), node[2])
    return node


def _prefix_effect(effect: Any, scope: _Scope) -> Any:
    target = str(getattr(effect, "target", ""))
    changes: dict[str, Any] = {}
    if target in scope.names and target not in scope.params:
        changes["target"] = scope.key(target)
    for name in ("index", "index2", "index3", "value", "condition"):
        node = getattr(effect, name, None)
        if isinstance(node, tuple):
            changes[name] = _prefix_node(node, scope)
    return dataclasses.replace(effect, **changes) if changes else effect


def _scoped_models(target: Any, named: list[tuple[str, Any]],
                   scopes: dict[str, _Scope]) -> list[Any]:
    """The op models with every state name prefixed by its contract."""
    out: list[Any] = []
    composed = len(scopes) > 1 or "" not in scopes
    for name, model in named:
        prefix = ""
        if composed:
            if "." not in name:
                # An operation that names no contract cannot be namespaced, and
                # converting it unqualified would merge two contracts' state.
                continue
            prefix = f"{name.split('.', 1)[0]}:"
        scope = scopes.get(prefix)
        if scope is None:
            continue
        model = copy.copy(model)
        model.guards = tuple(_prefix_node(g, scope)
                             for g in getattr(model, "guards", ()) or ())
        model.effects = tuple(_prefix_effect(e, scope)
                              for e in getattr(model, "effects", ()) or ())
        out.append(model)
    return out


# --------------------------------------------------------------------------- #
# The initial state, flattened
# --------------------------------------------------------------------------- #

def _flatten_state(state: dict[str, Any], prefix: str) -> dict[str, Any]:
    flat: dict[str, Any] = {}
    for name, value in state.items():
        if isinstance(value, bool):
            flat[f"{prefix}{name}"] = int(value)
        elif isinstance(value, (int, str)):
            # A string scalar is a deployment sentinel (an owner slot seeded
            # "admin"), not a quantity: it is carried so an identity comparison
            # stays exact instead of defaulting to zero.
            flat[f"{prefix}{name}"] = value
        elif isinstance(value, dict):
            for key, entry in value.items():
                if isinstance(entry, int) and not isinstance(entry, bool):
                    flat[f"{prefix}{name}[{key}]"] = entry
    return flat


def _initial(target: Any, scopes: dict[str, _Scope]) -> dict[str, Any]:
    flat: dict[str, Any] = {}
    for scope in scopes.values():
        flat.update(_flatten_state(scope.state, scope.key_prefix))
    return flat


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


# --------------------------------------------------------------------------- #
# The relations
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Bridged:
    """One derived invariant, as an ``Expr`` the symbolic layer can decide."""

    inv_id: str
    family: str
    expr: Expr
    #: Scoped mapping names the relation ranges over. A modelled write to one of
    #: them outside ``keys`` makes a negative a miss, not a proof.
    mappings: tuple[str, ...] = ()
    keys: tuple[str, ...] = ()


def _sum(exprs: list[Expr]) -> Expr:
    total: Expr = Const(0)
    for expr in exprs:
        total = Bin("+", total, expr)
    return total


def _keys_for(state: dict[str, Any], mapping: str,
              actors: tuple[str, ...]) -> tuple[str, ...]:
    """The keys the relation ranges over: the actors plus the seeded ones."""
    keys = set(actors)
    seeded = state.get(mapping)
    if isinstance(seeded, dict):
        keys |= {str(k) for k in seeded}
    return tuple(sorted(keys))


def _clean_name(name: str) -> bool:
    return bool(name) and not any(ch in name for ch in "[](). ")


def _bridge(inv_id: str, scope: _Scope) -> Optional[Bridged]:
    """The relation for ``inv_id`` inside ``scope``, or ``None`` when unsupported."""
    body = inv_id[len(scope.id_prefix):] if scope.id_prefix else inv_id
    state = scope.state
    if body.startswith("conservation:"):
        mapping, sep, total = body.split(":", 1)[1].rpartition("-")
        if not sep or not _clean_name(mapping) or not _clean_name(total):
            return None
        if not isinstance(state.get(total), int):
            return None
        keys = _keys_for(state, mapping, ACTORS)
        return Bridged(inv_id, "conservation",
                       eq(_sum([Var(f"{scope.key(mapping)}[{k}]") for k in keys]),
                          Var(scope.key(total))),
                       mappings=(scope.key(mapping),), keys=keys)
    if body.startswith("authorization:"):
        slot = body.split(":", 1)[1]
        if not _clean_name(slot) or slot not in state:
            return None
        # The expected holder is whatever the deployed state carries: a string
        # sentinel ("admin", deliberately not an actor) or a seeded address.
        expected = state.get(slot)
        if not isinstance(expected, (int, str)) or isinstance(expected, bool):
            return None
        return Bridged(inv_id, "authorization",
                       eq(Var(scope.key(slot)), Const(expected)))
    if body.startswith("cap:"):
        supply, sep, cap = body.split(":", 1)[1].rpartition("-")
        if not sep or not _clean_name(supply) or not _clean_name(cap):
            return None
        if not isinstance(state.get(supply), int) or not isinstance(state.get(cap), int):
            return None
        return Bridged(inv_id, "cap",
                       le(Var(scope.key(supply)), Var(scope.key(cap))))
    if body.startswith("ether:solvency:"):
        mapping = body.split(":", 2)[2]
        if not _clean_name(mapping) or not isinstance(state.get(mapping), dict):
            return None
        keys = _keys_for(state, mapping, ACTORS)
        balance = Var(scope.key(ETHER)) if scope.key_prefix else Var(ETHER)
        return Bridged(inv_id, "ether-solvency",
                       ge(balance, _sum([Var(f"{scope.key(mapping)}[{k}]")
                                         for k in keys])),
                       mappings=(scope.key(mapping),), keys=keys)
    if body.startswith("solvency:") or ":solvency:" in body:
        # ``<contract>:solvency:<mapping>-<token>``: the token balance the
        # contract holds must cover the claims it records. The scope's id prefix
        # already names the contract, so the head is usually empty here.
        if body.startswith("solvency:"):
            head, _sep, rest = "", "", body.split(":", 1)[1]
        else:
            head, _sep, rest = body.partition(":solvency:")
        mapping, sep, token = rest.rpartition("-")
        if not sep or not _clean_name(mapping) or not _clean_name(token):
            return None
        if not isinstance(state.get(mapping), dict):
            return None
        holder = head or scope.contract
        if not holder:
            return None
        keys = _keys_for(state, mapping, ACTORS)
        return Bridged(inv_id, "solvency",
                       ge(Var(f"{token}.balanceOf[{holder}]"),
                          _sum([Var(f"{scope.key(mapping)}[{k}]") for k in keys])),
                       mappings=(scope.key(mapping), f"{token}.balanceOf"),
                       keys=keys)
    return None


def symbolic_invariants(target: Any,
                        actors: tuple[str, ...] = ACTORS
                        ) -> tuple[list[Bridged], list[str], dict[str, _Scope]]:
    """The expressible invariants, the ones the bridge cannot express, the layout."""
    named = _named_op_models(target)
    scopes = _scopes(target, named)
    prefixes = sorted(scopes, key=len, reverse=True)
    bridged: list[Bridged] = []
    unbridgeable: list[str] = []
    for inv in target.invariants():
        inv_id = str(getattr(inv, "inv_id", ""))
        if not inv_id:
            continue
        scope = next((scopes[p] for p in prefixes if inv_id.startswith(p)), None)
        relation = _bridge(inv_id, scope) if scope is not None else None
        if relation is None:
            unbridgeable.append(inv_id)
        else:
            bridged.append(relation)
    bridged.sort(key=lambda b: FAMILIES.index(b.family)
                 if b.family in FAMILIES else len(FAMILIES))
    return bridged, unbridgeable, scopes


# --------------------------------------------------------------------------- #
# Replay
# --------------------------------------------------------------------------- #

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
            return str(inv.inv_id)
    return None


# --------------------------------------------------------------------------- #
# Partiality: what a negative over this run would be worth
# --------------------------------------------------------------------------- #

def _partial_reasons(relations: list[Bridged], models: list[Any],
                     skipped: list[str]) -> tuple[bool, list[str]]:
    """Whether the model is narrower than the target, and why.

    A relation is *exact* only if nothing the run models can write outside what
    it ranges over: a mapping keyed by a symbolic index lands wherever the solver
    picks, and an operation this layer cannot convert is not applied at all.
    """
    reasons: list[str] = []
    if skipped:
        reasons.append(f"{len(skipped)} operation(s) could not be modelled "
                       f"symbolically ({skipped[0]})")
    for relation in relations:
        if not relation.mappings:
            continue
        for model in models:
            for effect in getattr(model, "effects", ()) or ():
                name = str(getattr(effect, "target", ""))
                if name not in relation.mappings:
                    continue
                index = getattr(effect, "index", None)
                if index is None:
                    continue
                if isinstance(index, tuple) and index and index[0] == "sender":
                    continue
                if (isinstance(index, tuple) and index and index[0] == "num"
                        and str(index[1]) in relation.keys):
                    continue
                reasons.append(f"{relation.inv_id}: writes {name} through a key "
                               f"the relation cannot name")
    unique: list[str] = []
    for reason in reasons:
        if reason not in unique:
            unique.append(reason)
    return (not unique), unique


def _influence(ops: list[Any], relation: Bridged) -> list[Any]:
    """The operations that can move ``relation``, directly or through a guard.

    The executor visits every operation at every step, so a target with twenty
    operations costs ``(2 * 20) ** depth`` paths to answer a question about four
    of them. The cone is the transitive closure of "writes a variable this
    relation reads" and "writes a variable a cone operation's guard reads"; a
    search over it finds the same witness a search over everything would, and an
    operation outside it cannot change the answer without going through one that
    is inside.
    """
    from ..symbolic.expr import free_vars

    watched = set(free_vars(relation.expr))
    for mapping in relation.mappings:
        watched |= {f"{mapping}[{key}]" for key in relation.keys}
        watched.add(mapping)
    cone: list[Any] = []
    changed = True
    while changed:
        changed = False
        for op in ops:
            if op in cone:
                continue
            writes = {effect[1] for effect in op.effects
                      if effect[0] not in ("require", "push")}
            if not (writes & watched):
                continue
            cone.append(op)
            changed = True
            for guard in op.guards:
                watched |= free_vars(guard)
            for effect in op.effects:
                for position in (2, 3, 4):
                    if len(effect) > position and effect[position] is not None:
                        watched |= free_vars(effect[position])
    return cone


def _next_action(depth: int, time_budget: Optional[float]) -> str:
    wall = int(time_budget) if time_budget and float(time_budget) > 0 else 20
    return (f"blackheart assure bmc --source PATH --depth {depth + 8} "
            f"--bmc-budget {wall}")


# --------------------------------------------------------------------------- #
# The escalation
# --------------------------------------------------------------------------- #

def escalate(target: Any, *, depth: int, actors: tuple[str, ...] = ACTORS,
             max_paths: int = DEFAULT_MAX_PATHS,
             time_budget: Optional[float] = None) -> SourceBmcResult:
    """Run the deep SMT search over every invariant this bridge can express.

    The depth loop is the outer one: every relation is tried at depth 1, then at
    depth 2, and so on. A shallow break is therefore found in a handful of paths
    instead of after a dead relation has exhausted a deep budget, which is what
    turned a depth-1 witness into a truncated answer.

    A ``SAT`` is accepted only with a replay on the concrete target. A miss is
    ``UNSAT`` **only** when the converted model is the whole target's model and
    every relation ranges over every write it models; otherwise it is
    ``TRUNCATED`` with the narrowing named -- a partial model cannot prove a
    negative. ``time_budget`` of ``None`` or ``0`` means no wall clock.
    """
    relations, unbridgeable, scopes = symbolic_invariants(target, actors)
    bridged_ids = tuple(r.inv_id for r in relations)
    unbridgeable_ids = tuple(unbridgeable)
    if not relations:
        return SourceBmcResult(
            verdict=UNSUPPORTED, depth=depth, unbridgeable=unbridgeable_ids,
            reason=(f"no invariant this bridge can express (bridged families: "
                    f"{', '.join(FAMILIES)}); "
                    + (f"the target derives {', '.join(unbridgeable[:4])}"
                       if unbridgeable else "the target derives no invariant")),
        )
    named = _named_op_models(target)
    models = _scoped_models(target, named, scopes)
    ops, skipped = from_op_models(models, actors=actors)
    if not ops:
        return SourceBmcResult(
            verdict=UNSUPPORTED, depth=depth, bridged=bridged_ids,
            unbridgeable=unbridgeable_ids,
            reason=("; ".join(skipped[:3]) or
                    "no operation could be modelled symbolically"),
            next_action=("the symbolic layer does not follow calls; the directed "
                         "beam does: blackheart pipeline --source PATH --plan"),
        )
    domains = _domains(target)
    initial = _initial(target, scopes)
    exact, partial = _partial_reasons(relations, models, skipped)
    # ``None`` or ``0`` means "no wall clock"; any other value is a real
    # deadline, including a spent one (a negative budget truncates immediately
    # instead of quietly disabling the clock).
    deadline = (None if time_budget in (None, 0)
                else _time.monotonic() + float(time_budget))
    share_paths = max(500, max_paths // max(1, len(relations)))

    def result_for(relation: Bridged, *, verdict: str, reason: str, bound: dict,
                   solver: str = "builtin", witness: Optional[dict] = None,
                   replayed: bool = False, at: int = 0) -> SourceBmcResult:
        return SourceBmcResult(
            verdict=verdict, invariant_id=relation.inv_id, depth=at or depth,
            solver=solver, witness=witness, replayed=replayed,
            family=relation.family, reason=reason, bound=bound,
            bridged=bridged_ids, unbridgeable=unbridgeable_ids,
            next_action=(_next_action(depth, time_budget)
                         if verdict in (TRUNCATED, UNKNOWN) else ""),
        )

    # A relation no modelled operation can move is proved without a search, and
    # one whose cone is empty leaves the pending set immediately.
    pending: list[tuple[Bridged, list[Any]]] = []
    best: Optional[SourceBmcResult] = None
    for relation in relations:
        cone = _influence(ops, relation)
        if cone:
            pending.append((relation, cone))
            continue
        candidate = result_for(
            relation,
            verdict=UNSAT if exact else TRUNCATED,
            reason=("no modelled operation writes what this relation reads, so no "
                    "sequence can move it"
                    + ("" if exact else " (the model is narrower than the target, "
                                       "so this is not a proof)")),
            bound={"exact": exact, "partial": list(partial), "paths": 0},
        )
        if _better(candidate, best):
            best = candidate

    # Two passes, because the two failure modes pull in opposite directions. A
    # cheap shallow pass finds a shallow break in a handful of paths instead of
    # after a dead relation has exhausted a deep budget. A single deep pass then
    # gets the whole remaining budget, because a break that needs thirteen
    # ordered steps is invisible to a shallow one and must not be starved by it.
    shallow = [d for d in range(1, min(max(1, depth - 1), 4) + 1)]
    attempts = [(d, max(2000, max_paths // (8 * max(1, len(relations)))))
                for d in shallow]
    if depth not in [d for d, _ in attempts]:
        attempts.append((depth, share_paths))
    for attempt, (bound_depth, attempt_paths) in enumerate(attempts):
        final = attempt == len(attempts) - 1
        still: list[tuple[Bridged, list[Any]]] = []
        for relation, cone in pending:
            share: Optional[float] = None
            if deadline is not None:
                left = deadline - _time.monotonic()
                if left <= 0:
                    expired = result_for(
                        relation, verdict=TRUNCATED,
                        reason=("the wall clock expired before this relation was "
                                "decided; a wider budget is a next action, not a "
                                "negative"),
                        bound={"exact": False, "partial": list(partial)},
                        at=bound_depth,
                    )
                    if _better(expired, best):
                        best = expired
                    continue
                share = left / max(1, len(pending))
            try:
                result = bmc(cone, relation.expr, domains=domains,
                             initial=initial, depth=bound_depth,
                             max_paths=attempt_paths,
                             deadline=(_time.monotonic() + share) if share else deadline)
            except Exception as exc:  # noqa: BLE001 -- a lead stage must not sink the run
                candidate = result_for(
                    relation, verdict=UNKNOWN,
                    reason=f"the symbolic run raised {type(exc).__name__}: {exc}",
                    bound={"exact": False})
                if _better(candidate, best):
                    best = candidate
                continue
            bound = dict(result.bound)
            bound["exact"] = exact
            bound["partial"] = list(partial)
            bound["family"] = relation.family
            bound["operations"] = len(cone)
            if result.verdict == SAT and result.witness:
                steps = _steps(result.witness["sequence"],
                               result.witness["assignment"], named)
                broken = _replay(target, steps)
                if broken:
                    clean = [{k: v for k, v in s.items() if not k.startswith("_")}
                             for s in steps]
                    return SourceBmcResult(
                        verdict=SAT, invariant_id=broken, depth=bound_depth,
                        solver=result.solver,
                        witness={"steps": clean,
                                 "assignment": dict(result.witness["assignment"])},
                        replayed=True, family=relation.family,
                        reason="the symbolic witness replays on the concrete target",
                        bound=dict(bound, found_at=bound_depth),
                        bridged=bridged_ids, unbridgeable=unbridgeable_ids,
                    )
                candidate = result_for(
                    relation, verdict=UNKNOWN,
                    reason=("the symbolic witness did not break the concrete "
                            "invariant on replay; recorded as a miss, never a "
                            "finding"),
                    bound=bound, solver=result.solver, at=bound_depth)
                if _better(candidate, best):
                    best = candidate
                if not final:
                    still.append((relation, cone))
                continue
            verdict, reason = result.verdict, result.reason
            if verdict == UNSAT and final and not exact:
                verdict = TRUNCATED
                reason = ("the symbolic model is narrower than the target, so its "
                          "silence is not a proof: " + "; ".join(partial[:3]))
            candidate = result_for(relation, verdict=verdict, reason=reason,
                                   bound=bound, solver=result.solver,
                                   at=bound_depth)
            if not final:
                # A shallow pass proves nothing past its own depth, so the
                # relation stays pending whatever it answered.
                still.append((relation, cone))
                if verdict == SAT:
                    pass
                elif _better(candidate, best):
                    best = candidate
                continue
            if _better(candidate, best):
                best = candidate
        pending = still
        if not pending:
            break
    if best is None:
        return SourceBmcResult(
            verdict=UNKNOWN, depth=depth,
            reason="the symbolic search reached no decision; not a negative",
            bridged=bridged_ids, unbridgeable=unbridgeable_ids,
        )
    return best


_ORDER = {SAT: 0, TRUNCATED: 1, UNKNOWN: 2, UNSUPPORTED: 3, UNSAT: 4}


def _better(candidate: "SourceBmcResult", best: Optional["SourceBmcResult"]) -> bool:
    """Keep the strongest answer, and for a negative the deepest bound it holds at."""
    if best is None:
        return True
    if candidate.verdict != best.verdict:
        return _outranks(candidate.verdict, best.verdict)
    return candidate.depth > best.depth


def _outranks(candidate: str, current: str) -> bool:
    """A witness outranks a bounded miss, which outranks an undecided path.

    ``UNSAT`` ranks last on purpose: one invariant proven bounded must not hide
    another that was only truncated.
    """
    return _ORDER.get(candidate, 5) < _ORDER.get(current, 5)
