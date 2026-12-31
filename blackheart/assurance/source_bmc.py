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

from dataclasses import replace

from ..ingest.synthesize import _Call, _Effect
from ..symbolic.executor import expand_params, from_op_models
from ..symbolic.expr import (Bin, Const, Expr, Var, and_, eq, ge, le, ne,
                             not_, or_)
from .bmc import SAT, UNKNOWN, UNSAT, TRUNCATED, BmcResult, bmc

UNSUPPORTED = "UNSUPPORTED"
ACTORS = ("attacker", "victim")
ETHER = "__balance__"

#: The families this bridge can express, in the order they are reported: an
#: asset or authority break is the more valuable witness.
FAMILIES = ("authorization", "solvency", "ether-solvency", "conservation", "cap",
            "role-authorization", "unique-binding")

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
    #: Operations whose modelled callee was appended inline, so the relation sees
    #: a composed call's own state effects (`token.transfer` inside `withdraw`).
    inlined: tuple[str, ...] = ()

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
            "inlined": list(self.inlined),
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
        if self.inlined:
            parts.append(f"inlined: {', '.join(self.inlined)}")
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
    #: The contract's own name, for `address(this)`; a single-contract scope has
    #: no key prefix, so the name cannot be recovered from it.
    name: str = ""

    def key(self, name: str) -> str:
        return f"{self.key_prefix}{name}"

    @property
    def contract(self) -> str:
        return self.key_prefix.rstrip(".")


def _scope_of(id_prefix: str, key_prefix: str, target: Any,
              models: list[Any], name: str = "") -> _Scope:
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
                  names=frozenset(names), params=frozenset(params),
                  name=name or key_prefix.rstrip("."))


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
                                            sub, models, name=contract)
        return out
    return {"": _scope_of("", "", target, [model for _, model in named],
                          name=str(getattr(target, "name", "") or ""))}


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
    if kind == "id" and node[1] == "this":
        # `address(this)` is the contract the code belongs to, not a variable.
        return ("num", scope.name or scope.contract)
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
# Inlining a modelled call, and the finite address domain
# --------------------------------------------------------------------------- #

def _require_template() -> Any:
    """A blank effect to clone into a ``require`` step (shape only)."""
    from ..ingest.synthesize import _Effect

    return _Effect(kind="require", target="", index=None, value=())


def _subst_node(node: Any, env: dict[str, Any]) -> Any:
    """Replace ``("id", name)`` nodes named in ``env`` -- a callee's parameters."""
    if not isinstance(node, tuple) or not node:
        return node
    kind = node[0]
    if kind == "id":
        return env.get(str(node[1]), node)
    if kind == "index":
        return ("index", _subst_node(node[1], env), _subst_node(node[2], env))
    if kind == "bin":
        return ("bin", node[1], _subst_node(node[2], env), _subst_node(node[3], env))
    if kind in ("not", "neg"):
        return (kind, _subst_node(node[1], env))
    if kind == "member":
        return ("member", _subst_node(node[1], env), node[2])
    return node


def _subst_this(node: Any, contract: str) -> Any:
    """Replace an ``address(this)`` read with the contract's own name."""
    return _walk_id(node, "this", ("num", contract))


def _walk_id(node: Any, name: str, value: Any) -> Any:
    if not isinstance(node, tuple) or not node:
        return node
    kind = node[0]
    if kind == "id" and node[1] == name:
        return value
    if kind == "index":
        return ("index", _walk_id(node[1], name, value),
                _walk_id(node[2], name, value))
    if kind == "bin":
        return ("bin", node[1], _walk_id(node[2], name, value),
                _walk_id(node[3], name, value))
    if kind in ("not", "neg"):
        return (kind, _walk_id(node[1], name, value))
    if kind == "member":
        return ("member", _walk_id(node[1], name, value), node[2])
    return node


def _subst_sender(node: Any, value: Any) -> Any:
    """Replace a ``msg.sender`` read with ``value`` (a caller-frame constant)."""
    if not isinstance(node, tuple) or not node:
        return node
    kind = node[0]
    if kind == "sender":
        return value
    if kind == "index":
        return ("index", _subst_sender(node[1], value), _subst_sender(node[2], value))
    if kind == "bin":
        return ("bin", node[1], _subst_sender(node[2], value),
                _subst_sender(node[3], value))
    if kind in ("not", "neg"):
        return (kind, _subst_sender(node[1], value))
    if kind == "member":
        return ("member", _subst_sender(node[1], value), node[2])
    return node


def _param_names(model: Any) -> tuple[str, ...]:
    names: list[str] = []
    for decl in getattr(model, "param_decls", ()) or ():
        tokens = [t for t in str(decl).replace(",", " ").split()
                  if t not in ("memory", "calldata", "storage", "payable")]
        if tokens:
            names.append(tokens[-1])
    return tuple(names)


def _halt_value(model: Any) -> Any:
    for effect in getattr(model, "effects", ()) or ():
        if getattr(effect, "kind", "") == "halt":
            return getattr(effect, "value", None)
    return None


def _inline_internal(target: Any,
                     named: list[tuple[str, Any]]) -> tuple[list[Any], list[str]]:
    """Splice an operation's own *internal* helpers before conversion.

    ``from_op_models`` refuses an operation that makes a call, and
    ``_inline_calls`` only resolves a callee through the composition's *links*
    -- a helper declared in the same contract is not a link, so ``stake`` (whose
    body calls ``_setStake``/``_pointsAt``) stayed outside the symbolic view
    while the concrete model executed it. ``SynthesizedTarget.inlined_steps``
    already splices those helpers (bounded depth, parameter substitution); the
    spliced steps replace the model's ``effects``, and a call that still
    survives (an unlinked external receiver) leaves the model refused -- named
    by the converter, never half-simulated.
    """
    subs = getattr(target, "targets", None)
    out: list[Any] = []
    inlined: list[str] = []
    for name, model in named:
        sub = (subs.get(name.split(".", 1)[0])
               if isinstance(subs, dict) else target)
        if sub is None or not getattr(model, "calls", ()) \
                or not hasattr(sub, "inlined_steps"):
            out.append((name, model))
            continue
        try:
            steps = sub.inlined_steps(model)
        except Exception:  # noqa: BLE001 -- an unreadable splice is a gap
            out.append((name, model))
            continue
        # A call that survives the splice may still be a *linked* callee, which
        # `_inline_calls` resolves next; keeping it in `calls` lets that pass
        # decide, and the converter refuses only what is genuinely unresolved.
        surviving = tuple(s for s in steps if isinstance(s, _Call))
        # `_inline_calls` walks ``ordered``, so it must see the *spliced* list:
        # leaving the raw statements made it re-walk the internal calls, find no
        # link for a helper, and give the whole operation up.
        spliced = replace(
            model, effects=tuple(s for s in steps if isinstance(s, _Effect)),
            calls=surviving, ordered=tuple(steps))
        out.append((name, _inline_expression_calls(sub, spliced)))
        if not surviving:
            inlined.append(name)
    return out, inlined


def _inline_expression_calls(sub: Any, model: Any, depth: int = 3) -> Any:
    """Replace a call to a merged library helper with its return expression.

    ``x = a.mulDiv(b, c)`` becomes an expression node
    ``('call', 'mulDiv__uint256_uint256_uint256', args)``; the converter refuses
    a call with arguments, which took the whole operation out of the solver. The
    helper is a function of the same target (a library the synthesiser merged),
    so its own ``return_expr`` -- with its parameters bound to the call's
    arguments -- is exactly what the expression evaluates to. A helper with a
    body that calls, or no readable return, is left alone and stays a named gap.
    """
    callables = getattr(sub, "_callables", {}) or {}

    def walk(node: Any, level: int) -> Any:
        if isinstance(node, tuple):
            if (node and node[0] == "call" and isinstance(node[1], str)):
                callee = callables.get(node[1])
                if (callee is not None and callee is not model and level > 0
                        and getattr(callee, "return_expr", None) is not None
                        and not getattr(callee, "calls", ())):
                    args = (tuple(node[2])
                            if len(node) > 2 and isinstance(node[2], (tuple, list))
                            else ())
                    env = dict(zip(getattr(callee, "params", ()), args))
                    return walk(_subst_node(callee.return_expr, env), level - 1)
            return tuple(walk(item, level) if isinstance(item, (tuple, list)) else item
                         for item in node)
        return node

    effects = []
    for effect in getattr(model, "effects", ()) or ():
        changes: dict[str, Any] = {}
        for slot in ("value", "condition", "index", "index2"):
            node = getattr(effect, slot, None)
            if isinstance(node, tuple):
                changes[slot] = walk(node, depth)
        effects.append(replace(effect, **changes) if changes else effect)
    guards = tuple(walk(g, depth) if isinstance(g, tuple) else g
                   for g in (getattr(model, "guards", ()) or ()))
    return replace(model, effects=tuple(effects), guards=guards)


def _inline_calls(target: Any, named: list[tuple[str, Any]], models: list[Any],
                  scopes: Optional[dict[str, _Scope]] = None,
                  ) -> tuple[list[Any], list[str]]:
    """Append a *modelled* callee's guard and effects at its call site.

    `from_op_models` refuses an operation that carries a call, because a call
    whose outcome is unknown cannot be half-simulated. When the call resolves
    through the composition's own ``links`` to a callee whose body is modelled,
    the outcome is not unknown: its guards become ``require`` steps and its state
    effects follow, placed **where the call is** (the model's own statement
    order), with the callee's parameters bound to the call's arguments and its
    own ``msg.sender`` bound to the calling contract. That is what makes a
    composed ``token.transfer`` inside ``withdraw`` visible to a solvency
    relation -- including the caller's real balance being the one checked.

    Anything that does not resolve exactly (an unlinked receiver, a delegatecall,
    a gated call whose callee does not return a literal true, a parameter the
    call does not bind, a callee that itself calls) is left alone and stays a
    named gap.
    """
    # The *prefixed* copies: an inlined callee must write its own namespaced
    # state (`SolvencyToken.balanceOf`), never a bare `balanceOf` the relation
    # does not sum.
    by_name = {str(model.name): model for model in models}
    links = tuple(getattr(target, "links", ()) or ())
    out: list[Any] = []
    inlined: list[str] = []
    for model in models:
        calls = tuple(getattr(model, "calls", ()) or ())
        if not calls:
            out.append(model)
            continue
        name = str(model.name)
        if "." not in name:
            out.append(model)
            continue
        caller, _sep, caller_op = name.rpartition(".")
        scope = (scopes or {}).get(f"{caller}:")
        ordered = tuple(getattr(model, "ordered", ()) or ())
        if not ordered:
            out.append(model)
            continue

        def _bind(call: Any) -> Optional[tuple[Any, tuple[Any, ...], dict[str, Any]]]:
            """The callee, its call-condition, and the substitution env."""
            link = next((l for l in links
                         if getattr(l, "caller", "") == caller
                         and getattr(l, "caller_op", "") == caller_op
                         and getattr(l, "callee_op", "") == getattr(call, "op", "")
                         and not getattr(l, "delegate", False)), None)
            if link is None:
                return None
            callee = by_name.get(f"{link.callee}.{link.callee_op}")
            if callee is None or not getattr(callee, "modelled", True) \
                    or getattr(callee, "calls", None):
                return None
            params = _param_names(callee)
            args = tuple(getattr(call, "args", ()) or ())
            param_map = dict(getattr(link, "param_map", ()) or ())
            env: dict[str, Any] = {}
            for index, param in enumerate(params):
                bound = param_map.get(param)
                if bound is None and index < len(args):
                    bound = args[index]
                if bound is None:
                    return None
                if isinstance(bound, str):
                    bound = ("id", bound)
                # An argument is evaluated in the *caller's* frame, so
                # ``address(this)`` there is the calling contract -- the same
                # rewrite the caller's own effects get, and without it a deposit
                # credits a phantom `balanceOf[this]` key and no relation moves.
                env[param] = _subst_this(bound, caller)
            if getattr(call, "require_return", False):
                value = _halt_value(callee)
                if not (isinstance(value, tuple) and value and value[0] == "num"
                        and value[1]):
                    # The caller branches on the return value; a callee whose
                    # return is not a literal true cannot be inlined soundly.
                    return None
            return callee, tuple(getattr(call, "condition", ()) or ()), env

        rebuilt: list[Any] = []
        ok = True
        for stmt in ordered:
            if getattr(stmt, "op", None) is None:      # an effect
                # ``ordered`` holds the *raw* statements, so the caller's own
                # writes must be namespaced here exactly as ``_scoped_models``
                # namespaces ``model.effects``. Without it every inlined
                # operation wrote a bare ``balanceOf`` the relation never reads.
                rebuilt.append(_prefix_effect(stmt, scope) if scope else stmt)
                continue
            bound = _bind(stmt)
            if bound is None:
                ok = False
                break
            callee, condition, env = bound
            define = (lambda node: _subst_node(_subst_sender(node, ("num", caller)), env))
            for guard in getattr(callee, "guards", ()) or ():
                require = dataclasses.replace(
                    callee.effects[0] if callee.effects else _require_template(),
                    kind="require", target="", index=None, index2=None, index3=None,
                    path=(), member="", local=False, value=define(guard),
                    condition=condition or None)
                rebuilt.append(require)
            for effect in getattr(callee, "effects", ()) or ():
                if getattr(effect, "kind", "") == "halt":
                    continue
                changes = {}
                for slot in ("index", "index2", "index3", "value"):
                    node = getattr(effect, slot, None)
                    if isinstance(node, tuple):
                        changes[slot] = define(node)
                if condition:
                    changes["condition"] = condition
                rebuilt.append(dataclasses.replace(effect, **changes)
                               if changes else effect)
        if not ok:
            out.append(model)
            continue
        inlined_model = copy.copy(model)
        inlined_model.effects = tuple(rebuilt)
        inlined_model.calls = ()
        out.append(inlined_model)
        inlined.append(name)
    return out, inlined


def _address_values(target: Any, named: list[tuple[str, Any]]
                    ) -> dict[str, dict[str, tuple[Any, ...]]]:
    """The finite domain each string-valued parameter ranges over.

    It is the target's own declared domain (``OpSpec.param_domain``), so the
    symbolic search enumerates exactly the alphabet the concrete certifier does
    -- never a guessed address, and never a symbolic mapping key.
    """
    domains: dict[str, dict[str, tuple]] = {}
    for spec in getattr(target, "ops", lambda: [])():
        name = str(getattr(spec, "name", ""))
        domain = getattr(spec, "param_domain", None)
        if not isinstance(domain, dict):
            continue
        values = {param: tuple(v for v in vals if isinstance(v, str))
                  for param, vals in domain.items()}
        values = {param: vals for param, vals in values.items() if vals}
        if values:
            domains[name] = values
    return domains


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


def _state_domains(target: Any) -> dict[str, tuple[int, int]]:
    """Domains the code itself declares for its state slots.

    ``_domains`` collects *parameter* domains, so a relation about a state flag
    (``paused == 0``) was undecidable: the variable had no domain, and every path
    through the guard came back UNKNOWN. A slot the surface declares ``bool`` has
    the domain ``{0, 1}`` -- the code's own type, not an invented one. A slot of
    any other type is left without a domain, and the run names it as undecided
    rather than guessing.
    """
    out: dict[str, tuple[int, int]] = {}
    subs = []
    targets = getattr(target, "targets", None)
    if isinstance(targets, dict):
        subs = [(name, sub) for name, sub in targets.items()]
    else:
        subs = [(getattr(target, "name", ""), target)]
    for name, sub in subs:
        contract = getattr(sub, "contract", None) or getattr(sub, "surface", None)
        types = dict(getattr(contract, "state_types", {}) or {})
        for slot, typ in types.items():
            bare = str(typ).split()[-1].strip("[]")
            if bare != "bool":
                continue
            out.setdefault(slot, (0, 1))
            if name:
                out.setdefault(f"{name}.{slot}", (0, 1))
    return out


def _opaque_domains(models: list[Any]) -> dict[str, tuple[int, int]]:
    """The domains of the model's own declared opaque inputs.

    ``synthesize`` explores an opaque value over ``[0, 1, 10**18]``; the symbolic
    converter now carries it as a variable, so the same declared domain travels
    with it instead of leaving the decision undecided.
    """
    out: dict[str, tuple[int, int]] = {}
    for model in models:
        for effect in getattr(model, "effects", ()) or ():
            for slot in ("value", "condition", "index", "index2"):
                node = getattr(effect, slot, None)
                if isinstance(node, tuple) and node and node[0] == "opaque":
                    out.setdefault(str(node[1]), (0, 10**18))
                if isinstance(node, tuple) and node and node[0] == "call" \
                        and len(node) > 2 and node[2]:
                    out.setdefault(f"__call_{node[1]}", (0, 10**18))
        for node in getattr(model, "guards", ()) or ():
            stack = [node]
            while stack:
                item = stack.pop()
                if isinstance(item, tuple) and item and item[0] == "opaque":
                    out.setdefault(str(item[1]), (0, 10**18))
                elif isinstance(item, (tuple, list)):
                    stack.extend(item)
    return out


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
    for name, bounds in _state_domains(target).items():
        domains.setdefault(name, bounds)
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
    #: The violation predicates, each a conjunction the linear solver can decide.
    #: A table relation ("no one joins a role") is not one scalar comparison but
    #: a disjunction over its cells; the search runs one goal at a time, and any
    #: goal that holds is a witness. Empty means ``not(expr)``.
    goals: tuple[Expr, ...] = ()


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


def _all_of(exprs: list[Expr]) -> Expr:
    """A conjunction (``and_`` is binary)."""
    total = exprs[0]
    for expr in exprs[1:]:
        total = and_(total, expr)
    return total


def _any_of(exprs: list[Expr]) -> Expr:
    """A disjunction (``or_`` is binary)."""
    total = exprs[0]
    for expr in exprs[1:]:
        total = or_(total, expr)
    return total


def _clean_name(name: str) -> bool:
    return bool(name) and not any(ch in name for ch in "[](). ")


def _bridge(inv_id: str, scope: _Scope,
            actors: tuple[str, ...] = ACTORS) -> Optional[Bridged]:
    """The relation for ``inv_id`` inside ``scope``, or ``None`` when unsupported."""
    body = inv_id[len(scope.id_prefix):] if scope.id_prefix else inv_id
    state = scope.state
    if body.startswith("conservation:"):
        mapping, sep, total = body.split(":", 1)[1].rpartition("-")
        if not sep or not _clean_name(mapping) or not _clean_name(total):
            return None
        if not isinstance(state.get(total), int):
            return None
        keys = _keys_for(state, mapping, actors)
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
    if body.startswith("role-authorization:"):
        table, sep, _rest = body.split(":", 1)[1].partition(":")
        if not _clean_name(table) or not isinstance(state.get(table), dict):
            return None
        rows = state[table]
        if not isinstance(rows, dict):
            return None
        keys = _keys_for(state, table, actors)
        # A membership table is two levels (``hasRole[role][account]``); the
        # violation is any cell that was not set at deployment and is set now.
        goals = []
        for role, row in sorted(rows.items()):
            if not isinstance(row, dict):
                continue
            for account, granted in sorted(row.items()):
                key = f"{scope.key(table)}[{role}][{account}]"
                if isinstance(granted, bool) and granted:
                    continue          # already a member at deployment
                goals.append(eq(Var(key), Const(1)))
        if not goals:
            # Every cell is either a member or unwritten: read the *unwritten*
            # cells too, or the search would have nothing to try.
            for role in sorted({str(k) for k in rows} | set(actors)):
                for account in keys:
                    key = f"{scope.key(table)}[{role}][{account}]"
                    goals.append(eq(Var(key), Const(1)))
        if not goals:
            return None
        return Bridged(inv_id, "role-authorization", _all_of(goals),
                       mappings=(scope.key(table),), keys=keys,
                       goals=tuple(goals))

    if body.startswith("unique-binding:"):
        pair = body.split(":", 1)[1]
        forward, sep, reverse = pair.rpartition("-")
        if not sep or not _clean_name(forward) or not _clean_name(reverse):
            return None
        forward_rows = state.get(forward)
        reverse_rows = state.get(reverse)
        if not isinstance(forward_rows, dict) or not isinstance(reverse_rows, dict):
            return None
        # A handle is a *value* of the forward map as well as a key of the
        # reverse one, so the domain is both.
        keys = tuple(sorted({str(a) for a in actors}
                            | {str(k) for k in forward_rows}
                            | {str(v) for v in forward_rows.values()}
                            | {str(k) for k in reverse_rows}))
        goals = []
        for holder in keys:
            for handle in keys:
                if handle == holder:
                    continue      # a self-binding is not a clash
                goals.append(_all_of([
                    eq(Var(f"{scope.key(forward)}[{holder}]"), Const(handle)),
                    ne(Var(f"{scope.key(reverse)}[{handle}]"), Const(holder)),
                    ne(Var(f"{scope.key(reverse)}[{handle}]"), Const(0))]))
        if not goals:
            return None
        return Bridged(inv_id, "unique-binding", _any_of(goals),
                       mappings=(scope.key(forward), scope.key(reverse)),
                       keys=keys, goals=tuple(goals))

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
        keys = _keys_for(state, mapping, actors)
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
        keys = _keys_for(state, mapping, actors)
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
        relation = (_bridge(inv_id, scope, actors)
                    if scope is not None else None)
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

def _steps(sequence: list[str], assignment: dict[str, int], op_models: Any,
           bindings: Optional[list[dict]] = None) -> list[dict]:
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
        # A step decided over one *variant* of an operation carries the values
        # that selected it (`approve(spender=bank)`), and the replay has to run
        # that variant: without them the concrete target re-runs a lookalike and
        # the witness "does not break the invariant".
        if bindings and index < len(bindings):
            params.update(bindings[index] or {})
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


def _influence(ops: list[Any], relation: Bridged,
               ) -> tuple[list[Any], set[str]]:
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

    # The relation's own variables are exactly what it reads: the sum is over
    # concrete keys, so a write to any other key cannot move it. (Widening this
    # to every key of every mapping it mentions pulled a six-address domain's
    # whole token surface into the cone: 58 operations, 116 branches per step.)
    watched = set(free_vars(relation.expr))
    keys = {key for key in relation.keys}

    cone: list[Any] = []
    changed = True
    while changed:
        changed = False
        for op in ops:
            if op in cone:
                continue
            writes: set[str] = set()
            for effect in op.effects:
                if effect[0] in ("require", "push"):
                    continue
                writes |= written_names(effect, set(relation.mappings),
                                        tuple(relation.keys))
            if not (writes & watched):
                continue
            cone.append(op)
            changed = True
            for guard in op.guards:
                watched |= free_vars(guard) | read_names(guard, keys)
            for effect in op.effects:
                for position in (2, 3, 4):
                    if len(effect) > position and effect[position] is not None:
                        watched |= (free_vars(effect[position])
                                    | read_names(effect[position], keys))
    return cone, watched


def read_names(expr: Any, keys: tuple[str, ...] | set[str]) -> set[str]:
    """The concrete state names an expression reads (``m[a][b]``).

    ``free_vars`` stops at the bare mapping name, so a guard reading
    ``allowance[msg.sender][bank]`` looked like a read of "some allowance" and a
    write to ``allowance[attacker][bank]`` was not recognised as feeding it.
    A key that is the acting address names one slot per actor.
    """
    from ..symbolic.expr import Const, Var

    names: set[str] = set()

    def walk(node: Any) -> None:
        if node is None:
            return
        kind = type(node).__name__
        if kind == "Var":
            names.add(node.name)
        elif kind == "Index":
            base = node.base if isinstance(node.base, str) else None
            parts = [node.index] + ([node.second] if node.second is not None else [])
            concrete = all(isinstance(p, Const)
                           or (isinstance(p, Var) and p.name == "sender")
                           for p in parts)
            if base is not None:
                names.add(base)
                if concrete:
                    for actor in keys:
                        names.add(base + "".join(
                            f"[{p.value if isinstance(p, Const) else actor}]"
                            for p in parts))
            for part in parts:
                walk(part)
            if base is None:
                walk(node.base)
        elif kind == "Bin":
            walk(node.left)
            walk(node.right)
        elif kind in ("Not", "BitNot", "Neg"):
            walk(node.operand)
        else:
            for attr in ("left", "right", "operand", "base", "index", "second"):
                if hasattr(node, attr):
                    walk(getattr(node, attr))

    walk(expr)
    return names


def written_names(effect: Any, mappings: set[str],
                  keys: tuple[str, ...]) -> set[str]:
    """What an effect writes, as concrete state names (``m[key]``).

    One rule, shared by the influence cone and the slicer: a write at a concrete
    key names exactly that key, ``mapping[msg.sender]`` names one key per actor,
    and a symbolic key names the whole mapping (it may hit any key).
    """
    from ..symbolic.expr import Const, Var

    target = effect[1]
    if target not in mappings:
        return {str(target)}
    index = effect[3] if len(effect) > 3 else None
    if index is None:
        return {str(target)}
    if isinstance(index, tuple):
        if all(isinstance(k, Const) for k in index):
            return {str(target) + "".join(f"[{k.value}]" for k in index)}
        # ``m[msg.sender][key]`` (an ERC-20 ``allowance[from][spender]`` write):
        # the acting address is concrete, so this names one slot per actor. Read
        # as a bare mapping name it was invisible to the slicer, every
        # ``approve`` variant collapsed into the first one -- and a deposit that
        # reads ``allowance[attacker][bank]`` then could not be satisfied, which
        # made the whole flow undecidable.
        if all(isinstance(k, Const) or (isinstance(k, Var) and k.name == "sender")
               for k in index):
            names: set[str] = set()
            for actor in keys:
                parts = [k.value if isinstance(k, Const) else actor for k in index]
                names.add(str(target) + "".join(f"[{part}]" for part in parts))
            return names
        return {str(target)}
    if isinstance(index, Const):
        return {f"{target}[{index.value}]"}
    if isinstance(index, Var) and index.name == "sender":
        return {f"{target}[{key}]" for key in keys}
    return {str(target)}


def _variant_signature(op: Any, watched: set[str], mappings: set[str],
                       keys: tuple[str, ...]) -> tuple:
    """What this variant looks like *to this goal*: watched guards and writes.

    Two variants of one operation that agree here write only state no cone
    operation writes and read, in a guard, only state no cone operation reads --
    so a sequence over the cone reaches the same states either way. Keeping both
    multiplies the alphabet for nothing, and the alphabet is the branch factor a
    deep search cannot afford.
    """
    from ..symbolic.expr import free_vars

    guards = tuple(guard for guard in op.guards
                   if (free_vars(guard) | read_names(guard, keys)) & watched)
    # Only the *written name* makes an effect observable to this goal. The
    # written *value* does not: every variant of `transferFrom` writes
    # `Var("amount")`, and counting that as watched kept all 36.
    # A write is observable through the *slots* it can hit, so two variants that
    # write different keys of one mapping are not interchangeable when one of
    # those keys is read: `approve(spender=bank)` feeds the deposit's
    # `allowance[from][bank]` guard and `approve(spender=other)` does not.
    # Comparing raw effect tuples kept all five variants and comparing bare
    # mapping names kept one wrong one; comparing the watched slots keeps the
    # right one and merges the rest, which is what the slice is for.
    effects = []
    for effect in op.effects:
        if effect[0] in ("require", "halt"):
            effects.append(effect)
            continue
        hits = frozenset(written_names(effect, mappings, keys) & watched)
        if hits:
            effects.append((effect[0], effect[1], effect[3] if len(effect) > 3 else None,
                            effect[2], hits))
    return (op.name, guards, tuple(effects))


def slice_for_cone(ops: list[Any], watched: set[str], relation: Any,
                   ) -> tuple[list[Any], int, bool]:
    """One variant per behaviour this goal can observe.

    Returns the sliced list, how many variants were dropped, and whether the
    slice is **exact** -- exact when every dropped variant carried the same
    guards as the representative it merged into, because then only the write
    targets differed and no cone operation can observe them. A guess stays a
    guess: an approximate slice may not answer ``UNSAT``.
    """
    # The cone's watch set also carries bare mapping names (a write at a
    # symbolic key may hit any of them). For the slicer only a *concrete* name is
    # observable: a variant writing `balanceOf[SafeBank]` cannot move a relation
    # over `balanceOf[VulnerableBank]`, and treating the bare mapping name as
    # watched kept all 36 transferFrom variants on a two-contract fixture.
    # Every name any operation writes with an index is a mapping, not only the
    # relation's own: `solvency` is about `balanceOf`, but a variant that writes
    # `allowance[k][sender]` is still writing a *keyed* table.
    mappings = set(relation.mappings)
    mappings |= {str(effect[1]) for op in ops for effect in op.effects
                 if len(effect) > 3 and effect[3] is not None}
    # A parameter is the caller's choice, never a state name: `amount` and
    # `sender` appear in the cone's watch set because guards read them, and
    # treating them as state kept every variant alive.
    params = {name for op in ops for name in op.params}
    concrete = {name for name in watched
                if "[" in name or (name not in mappings and name not in params)}
    kept: list[Any] = []
    index: dict[tuple, Any] = {}
    dropped = 0
    exact = True
    for op in ops:
        signature = _variant_signature(op, concrete, mappings,
                                       tuple(relation.keys))
        keeper = index.get(signature)
        if keeper is not None:
            dropped += 1
            if tuple(op.guards) != tuple(keeper.guards):
                # The merged variant's guard reads state outside the cone, so
                # reachability could differ: the slice is no longer exact.
                exact = False
            continue
        index[signature] = op
        kept.append(op)
    return kept, dropped, exact


def _next_action(depth: int, time_budget: Optional[float],
                 max_paths: int = DEFAULT_MAX_PATHS) -> str:
    """The command that moves the work forward -- with flags this CLI has."""
    wall = int(time_budget) if time_budget and float(time_budget) > 0 else 20
    return (f"blackheart assure bmc --source PATH --contract NAME "
            f"--depth {depth + 8} --max-paths {max(2 * max_paths, 200_000)} "
            f"--bmc-budget {max(2 * wall, 60)}")


# --------------------------------------------------------------------------- #
# The escalation
# --------------------------------------------------------------------------- #

def escalate(target: Any, *, depth: int, actors: tuple[str, ...] = ACTORS,
             max_paths: int = DEFAULT_MAX_PATHS,
             time_budget: Optional[float] = None,
             use_plan: bool = False,
             only_prefix: str = "") -> SourceBmcResult:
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
    named = _named_op_models(target)
    # Every address the model can supply is a key some operation may write, so a
    # sum relation must include them: a write to a key outside the sum would make
    # a false witness (the replay refuses it, at the cost of an answer).
    extras: list[str] = []
    for values in _address_values(target, named).values():
        for domain in values.values():
            extras.extend(v for v in domain if isinstance(v, str))
    keys = tuple(dict.fromkeys(actors + tuple(extras)))
    relations, unbridgeable, scopes = symbolic_invariants(target, keys)
    if only_prefix:
        # A composed tree carries the target *and* its guarded twin. A verdict
        # about the twin is not a verdict about the target, so a caller that
        # named one contract gets only that contract's relations -- and none at
        # all when the composition derives nothing about it.
        relations = [r for r in relations
                     if r.inv_id.startswith(only_prefix + ":")]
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
    named, inlined_internal = _inline_internal(target, named)
    models = _scoped_models(target, named, scopes)
    models, inlined = _inline_calls(target, named, models, scopes)
    inlined = list(inlined) + inlined_internal
    initial = _initial(target, scopes)
    ops, skipped = from_op_models(models, actors=actors,
                                  state_names=set(initial), opaque_calls=True)
    # A mapping key must be concrete, so a string-valued parameter is expanded
    # over the target's own declared domain -- the alphabet the concrete
    # certifier enumerates, never a guessed address.
    ops, unexpanded = expand_params(ops, _address_values(target, named))
    skipped = list(skipped) + list(unexpanded)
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
    for name, bounds in _opaque_domains([m for _, m in named]).items():
        domains.setdefault(name, bounds)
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
        sizes = result_slices.get(relation.inv_id)
        if sizes:
            bound = dict(bound, alphabet={"cone": sizes[0], "sliced": sizes[1],
                                          "dropped": sizes[2]})
        return SourceBmcResult(
            verdict=verdict, invariant_id=relation.inv_id, depth=at or depth,
            solver=solver, witness=witness, replayed=replayed,
            family=relation.family, reason=reason, inlined=tuple(inlined),
            bound=bound,
            bridged=bridged_ids, unbridgeable=unbridgeable_ids,
            next_action=(_next_action(depth, time_budget)
                         if verdict in (TRUNCATED, UNKNOWN) else ""),
        )

    # A relation no modelled operation can move is proved without a search, and
    # one whose cone is empty leaves the pending set immediately.
    pending: list[tuple[Bridged, list[Any]]] = []
    result_slices: dict[str, tuple[int, int, int]] = {}
    best: Optional[SourceBmcResult] = None
    for relation in relations:
        cone, watched = _influence(ops, relation)
        if cone:
            # One variant per behaviour this goal can observe: the alphabet is
            # the branch factor, and two variants that differ only in state no
            # cone operation reads are indistinguishable to the question asked.
            sliced, dropped, slice_exact = slice_for_cone(list(cone), watched,
                                                         relation)
            if dropped:
                result_slices[relation.inv_id] = (len(cone), len(sliced), dropped)
            if not slice_exact and exact:
                exact = False
                partial.append(f"{relation.inv_id}: the alphabet is sliced, so a "
                               f"negative is not a proof")
            pending.append((relation, sliced))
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
    attempts = [(d, share_paths) for d in shallow]
    if depth not in [d for d, _ in attempts]:
        attempts.append((depth, share_paths))

    def allowance(bound_depth: int, cone: list[Any]) -> int:
        """Paths a shallow pass may spend: enough to *complete*, never more.

        A pass whose whole tree fits is worth finishing -- an exhaustive answer at
        depth 3 is a real answer, and truncating it by a fraction of the budget
        only repeats what the deep pass would find, one depth too late. A pass
        that cannot fit is bounded by the per-relation share, because spending the
        deep budget on a shallow tree starves the pass that needed it. The branch
        factor is the sliced alphabet, which is what the slicer exists to cut.
        """
        branches = len(cone) + 2
        if bound_depth >= 4:          # a shallow depth is at most 4
            estimate = share_paths
        else:
            estimate = 2 * branches ** bound_depth
        return min(share_paths, max(2000, estimate))
    # Relations the final pass could not decide. They are what a plan is worth
    # trying for, and the ladder's own `pending` list is empty by construction
    # after its last pass (it is only carried forward between passes).
    open_relations: list[tuple[Bridged, list[Any]]] = []
    for attempt, (bound_depth, _share_paths) in enumerate(attempts):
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
                # Each relation is searched for *one goal at a time*: a table
                # relation is a disjunction of cell violatations, and the linear
                # solver decides a conjunction. ``not(goal)`` is the property the
                # search tries to falsify, so the shape of the older families is
                # unchanged (their single goal is ``not(expr)``).
                goals = relation.goals or (not_(relation.expr),)
                chosen: Optional[BmcResult] = None
                for goal in goals:
                    trial = bmc(cone, not_(goal), domains=domains,
                                initial=initial, depth=bound_depth,
                                max_paths=allowance(bound_depth, cone),
                                deadline=((_time.monotonic() + share) if share
                                          else deadline))
                    if trial.verdict == SAT and trial.witness:
                        chosen = trial
                        break
                    if chosen is None or (_ORDER.get(trial.verdict, 5)
                                          < _ORDER.get(chosen.verdict, 5)):
                        chosen = trial
                if chosen is None:                      # no goals (never: guarded above)
                    raise ValueError("relation carries no goal")
                result = chosen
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
            if final and verdict in (TRUNCATED, UNKNOWN, UNSUPPORTED):
                open_relations.append((relation, cone))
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
    if best.verdict == UNSAT and best.depth:
        # An `UNSAT` here is a statement about the *symbolic model*, and that
        # model is narrower than the target: an inlined callee's unmodelled
        # effect, a guard the bridge cannot read. The certifier enumerates the
        # concrete model, so a break it replays to the same depth is evidence the
        # model is narrow -- and the claim is withdrawn, never kept.
        started = _time.monotonic()
        broken = _certifier_break(target, best.invariant_id, best.depth)
        checked = ("contradicted" if broken
                   else ("agreed"
                         if _time.monotonic() - started < 10.0 else "budget"))
        best = dataclasses.replace(best, bound=dict(best.bound,
                                                    cross_check=checked))
        if broken:
            best = dataclasses.replace(
                best, verdict=UNKNOWN,
                reason=("the symbolic model proved no counterexample within depth "
                        f"{best.depth}, but the bounded certifier replays a break of "
                        f"{broken} at that depth: the bridge is narrower than the "
                        "target here, so its silence is withdrawn and the result is "
                        "undecided rather than a negative"),
            )

    if use_plan and best.verdict in (TRUNCATED, UNKNOWN) and open_relations:
        # Escalation, not a second opinion: the enumeration visits every
        # operation at every step, so an ordered lifecycle costs
        # ``branches ** depth``. A plan fixes the *order*, which turns the same
        # question into ``variants ** depth`` over one operation per step -- and a
        # SAT is still accepted only when it replays.
        script, source = _plan_script(
            target, depth, tuple(r.inv_id for r, _cone in open_relations))
        if script:
            scripted = _scripted(target, open_relations, script, source, domains, initial,
                                 actors, result_slices, exact, partial,
                                 bridged_ids, unbridgeable_ids)
            if scripted is not None:
                # A scripted attempt that loses is still part of the record: the
                # operator has to know the lever fired and what it answered,
                # otherwise "no order was tried" and "the order does not break it"
                # read the same.
                best = dataclasses.replace(
                    best,
                    bound=dict(best.bound, scripted={"source": source,
                                                     "script": list(script),
                                                     "verdict": scripted.verdict,
                                                     "reason": scripted.reason}),
                )
                if _better(scripted, best):
                    best = scripted
    return best


def _certifier_break(target: Any, invariant_id: str, depth: int,
                     budget: float = 10.0) -> str:
    """The invariant id the bounded certifier breaks to ``depth``, else ``""``.

    Restricted to the relation under test, because the question is one relation's
    claim and not the tree's. A run that overruns its wall clock answers nothing:
    an undecided cross-check must never read as agreement.
    """
    try:
        from .certify import CertifyConfig, certify

        started = _time.monotonic()
        config = CertifyConfig(
            max_depth=max(1, min(depth, 6)),
            max_sequences=200_000,
            invariant_filter=(invariant_id,) if invariant_id else (),
        )
        certificate = certify(target, config)
        if _time.monotonic() - started > budget:
            return ""
        for violation in certificate.violations:
            got = str(violation.get("invariant_id", ""))
            if not invariant_id or got == invariant_id:
                return got or invariant_id
    except Exception:  # noqa: BLE001 -- a cross-check must not sink the run
        return ""
    return ""


def _plan_script(target: Any, depth: int,
                 relations: tuple[str, ...] = ()) -> tuple[list[str], str]:
    """An operation *order* worth trying, from the two searches that reach depth.

    The planner reads the guard the goal refused on and chains the operations
    that write what it reads; the bounded certifier enumerates a covering set and
    is cheap enough to reach a short ordered lifecycle. Either one can supply the
    order. The order is a guess about the target, never about safety: a scripted
    search answers "this order does not break it".
    """
    try:
        from ..discovery.planner import plan_to_violation

        plan = plan_to_violation(target, max_depth=max(2, depth),
                                 time_budget=20.0)
        if plan.found:
            return [step.action for step in plan.steps], "planner"
    except Exception:  # noqa: BLE001 -- a plan source must not sink the run
        pass
    try:
        from .certify import CertifyConfig, certify

        # Restricted to the relations still pending: the order is wanted for
        # *them*, and an unfiltered enumeration spends the same budget on the
        # relations that were already decided.
        certificate = certify(target, CertifyConfig(
            max_depth=max(2, depth), max_sequences=200_000,
            invariant_filter=relations))
        for violation in certificate.violations:
            steps = violation.get("minimal_sequence") or []
            if steps:
                return [str(step.get("action", "")) for step in steps], \
                    "certifier"
    except Exception:  # noqa: BLE001
        pass
    return [], ""


def _scripted(target: Any, pending: list[tuple[Any, list[Any]]], script: list[str],
              source: str, domains: dict[str, tuple[int, int]], initial: Any,
              actors: tuple[str, ...], slices: dict[str, tuple[int, int, int]],
              exact: bool, partial: list[str], bridged: tuple[str, ...],
              unbridgeable: tuple[str, ...]) -> Optional["SourceBmcResult"]:
    """Run the pending relations over a fixed operation order, then replay.

    A certifier-supplied order is not a guess: the certifier already *replays* a
    break over it. So a symbolic ``UNSAT`` there is not "this order does not break
    it" -- it is the bridge contradicting a concrete run, and the answer is
    withdrawn as a demonstrated narrow model, never reported as a miss.
    """
    best: Optional[SourceBmcResult] = None
    for relation, cone in pending:
        goals = relation.goals or (not_(relation.expr),)
        chosen: Optional[BmcResult] = None
        for goal in goals:
            trial = bmc(cone, not_(goal), domains=domains, initial=initial,
                         depth=len(script), max_paths=20_000, script=script)
            if trial.verdict == SAT and trial.witness:
                chosen = trial
                break
            if chosen is None or (_ORDER.get(trial.verdict, 5)
                                  < _ORDER.get(chosen.verdict, 5)):
                chosen = trial
        if chosen is None:
            continue
        bound: dict = dict(chosen.bound)
        bound.update({"exact": exact, "partial": list(partial),
                      "family": relation.family, "operations": len(cone),
                      "script": list(script), "script_source": source})
        if slices.get(relation.inv_id):
            sizes = slices[relation.inv_id]
            bound["alphabet"] = {"cone": sizes[0], "sliced": sizes[1],
                                 "dropped": sizes[2]}
        if chosen.verdict == SAT and chosen.witness:
            steps = _steps(chosen.witness["sequence"],
                           chosen.witness["assignment"],
                           _named_op_models(target),
                           chosen.witness.get("bindings"))
            broken = _replay(target, steps)
            if broken:
                clean = [{k: v for k, v in s.items() if not k.startswith("_")}
                         for s in steps]
                candidate = SourceBmcResult(
                    verdict=SAT, invariant_id=broken, depth=len(script),
                    solver=chosen.solver,
                    witness={"steps": clean,
                             "assignment": dict(chosen.witness["assignment"])},
                    replayed=True, family=relation.family,
                    reason=(f"a {source}-supplied order was decided symbolically "
                            f"and the witness replays on the concrete target"),
                    bound=bound, bridged=bridged, unbridgeable=unbridgeable,
                )
            else:
                candidate = SourceBmcResult(
                    verdict=UNKNOWN, invariant_id=relation.inv_id,
                    depth=len(script), solver=chosen.solver,
                    family=relation.family,
                    reason=("the scripted witness did not break the concrete "
                            "invariant on replay; recorded as a miss, never a "
                            "finding"),
                    bound=bound, bridged=bridged, unbridgeable=unbridgeable,
                )
        elif chosen.verdict == UNSAT and source == "certifier":
            bound["cross_check"] = "contradicted"
            candidate = SourceBmcResult(
                verdict=UNKNOWN, invariant_id=relation.inv_id,
                depth=len(script), solver=chosen.solver,
                family=relation.family,
                reason=("the concrete certifier replays a break over this exact "
                        "order, so the symbolic model's silence here is a "
                        "demonstrated narrow model -- an undecided relation, "
                        "never a negative"),
                bound=bound, bridged=bridged, unbridgeable=unbridgeable,
                next_action=("the certifier's own witness is the reproduction; "
                             "read why the bridge's model is narrower (an inlined "
                             "callee's unmodelled effect, a guard it cannot read) "
                             "before trusting its silence on any relation"),
            )
        else:
            candidate = SourceBmcResult(
                verdict=TRUNCATED if chosen.verdict == UNSAT else chosen.verdict,
                invariant_id=relation.inv_id, depth=len(script),
                solver=chosen.solver, family=relation.family,
                reason=(f"over the {source}-supplied order the symbolic search "
                        f"answered {chosen.verdict}: this order does not break "
                        f"it, which is not a statement about the target"),
                bound=bound, bridged=bridged, unbridgeable=unbridgeable,
            )
        if _better(candidate, best):
            best = candidate
        if candidate.verdict == SAT:
            break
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
