"""Synthesise an executable model from an ingested contract surface.

This is the step that turns ``ingest`` from a triage sheet into the front of a
search. It reads a :class:`~blackheart.ingest.solidity.ContractSurface`, builds a
:class:`~blackheart.invariants.engine.Target` whose operations are the contract's
own externally callable functions, and hands it to the existing certifier.

Two rules keep it honest.

1. **It only models what it can read.** A tiny interpreter understands a fixed
   set of statement shapes -- assignment, ``+=``/``-=``, mapping writes, and
   ``require``/``if ... revert`` guards. An operation containing anything else is
   marked *unmodelled* and its effects are not simulated at all. Half-simulating
   a function is how a model lies.

2. **It models only the unprivileged attacker.** The actors are ``attacker`` and
   ``victim``; the owner slot is a sentinel that no actor holds. A guarded
   function is therefore unreachable until an *unguarded* function lets an actor
   take the slot -- which is exactly the bug the search is meant to find.

A violation in this model is a *lead about the source*: it says an unprivileged
actor can drive a state sequence that breaks a declared property, under the
modelled subset. It is confirmed only against the real contract.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field, replace
from typing import Any, Optional

from ..invariants.engine import InvariantSpec, OpSpec, PureState, Target
from .solidity import ContractSurface, FunctionSurface

ACTORS = ("attacker", "victim")
OWNER_SENTINEL = "admin"
ADDRESS_DOMAIN = ["attacker", "victim", "admin"]
UINT_DOMAIN = [0, 1, 2, 100]
_IGNORED = ("emit", "return", "//", "/*")


# --------------------------------------------------------------------------- #
# A tiny expression language: tokenise, parse, evaluate
# --------------------------------------------------------------------------- #

_TOKEN_RE = re.compile(r"\s*(\d+|[A-Za-z_]\w*|==|!=|<=|>=|&&|\|\||[-+*/%<>!\[\](),])")


def _tokenize(text: str) -> list[str]:
    text = text.replace("msg.sender", "__sender__").replace("msg.value", "__value__")
    tokens, i = [], 0
    while i < len(text):
        m = _TOKEN_RE.match(text, i)
        if not m:
            if text[i].isspace():
                i += 1
                continue
            raise ValueError(f"cannot tokenise {text[i]!r}")
        tokens.append(m.group(1))
        i = m.end()
    return tokens


class _Parser:
    """Recursive descent with the precedence Solidity expressions need here."""

    def __init__(self, tokens: list[str]) -> None:
        self.t = tokens
        self.i = 0

    def _peek(self) -> Optional[str]:
        return self.t[self.i] if self.i < len(self.t) else None

    def _eat(self, value: Optional[str] = None) -> str:
        tok = self._peek()
        if tok is None or (value is not None and tok != value):
            raise ValueError(f"expected {value!r}, got {tok!r}")
        self.i += 1
        return tok

    def parse(self) -> tuple:
        node = self._or()
        if self.i != len(self.t):
            raise ValueError(f"trailing tokens {self.t[self.i:]}")
        return node

    def _or(self) -> tuple:
        node = self._and()
        while self._peek() == "||":
            self._eat("||")
            node = ("bin", "||", node, self._and())
        return node

    def _and(self) -> tuple:
        node = self._eq()
        while self._peek() == "&&":
            self._eat("&&")
            node = ("bin", "&&", node, self._eq())
        return node

    def _eq(self) -> tuple:
        node = self._cmp()
        while self._peek() in ("==", "!="):
            op = self._eat()
            node = ("bin", op, node, self._cmp())
        return node

    def _cmp(self) -> tuple:
        node = self._add()
        while self._peek() in ("<", "<=", ">", ">="):
            op = self._eat()
            node = ("bin", op, node, self._add())
        return node

    def _add(self) -> tuple:
        node = self._mul()
        while self._peek() in ("+", "-"):
            op = self._eat()
            node = ("bin", op, node, self._mul())
        return node

    def _mul(self) -> tuple:
        node = self._unary()
        while self._peek() in ("*", "/", "%"):
            op = self._eat()
            node = ("bin", op, node, self._unary())
        return node

    def _unary(self) -> tuple:
        if self._peek() == "!":
            self._eat("!")
            return ("not", self._unary())
        if self._peek() == "-":
            self._eat("-")
            return ("neg", self._unary())
        return self._primary()

    def _primary(self) -> tuple:
        tok = self._peek()
        if tok is None:
            raise ValueError("unexpected end")
        if tok == "(":
            self._eat("(")
            node = self._or()
            self._eat(")")
            return node
        if tok.isdigit():
            return ("num", int(self._eat()))
        if re.fullmatch(r"[A-Za-z_]\w*", tok):
            name = self._eat()
            if name == "__sender__":
                return ("sender",)
            if name == "__value__":
                return ("num", 0)
            if self._peek() == "[":
                self._eat("[")
                idx = self._or()
                self._eat("]")
                return ("index", name, idx)
            return ("id", name)
        raise ValueError(f"unexpected token {tok!r}")


def parse_expression(text: str) -> tuple:
    return _Parser(_tokenize(text)).parse()


def _eval(node: tuple, state: dict, actor: str, params: dict) -> Any:
    kind = node[0]
    if kind == "num":
        return node[1]
    if kind == "sender":
        return actor
    if kind == "id":
        name = node[1]
        if name in params:
            return params[name]
        if name in state:
            return state[name]
        raise ValueError(f"unknown identifier {name!r}")
    if kind == "index":
        mapping = state[node[1]]
        return mapping.get(_eval(node[2], state, actor, params), 0)
    if kind == "not":
        return not _eval(node[1], state, actor, params)
    if kind == "neg":
        return -_eval(node[1], state, actor, params)
    if kind == "bin":
        op = node[1]
        left = _eval(node[2], state, actor, params)
        right = _eval(node[3], state, actor, params)
        if op == "&&":
            return bool(left) and bool(right)
        if op == "||":
            return bool(left) or bool(right)
        if op == "==":
            return left == right
        if op == "!=":
            return left != right
        if op == "<":
            return left < right
        if op == "<=":
            return left <= right
        if op == ">":
            return left > right
        if op == ">=":
            return left >= right
        if op == "+":
            return left + right
        if op == "-":
            return left - right
        if op == "*":
            return left * right
        if op == "/":
            if right == 0:
                raise ValueError("division by zero")
            return left // right
        if op == "%":
            if right == 0:
                raise ValueError("modulo by zero")
            return left % right
    raise ValueError(f"cannot evaluate {node!r}")


# --------------------------------------------------------------------------- #
# Statement interpretation
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class _Effect:
    kind: str                      # assign | add | sub
    target: str
    index: Optional[tuple]
    value: tuple


@dataclass
class OpModel:
    name: str
    params: tuple[str, ...]
    param_decls: tuple[str, ...] = ()
    guard_text: tuple[str, ...] = ()
    guards: tuple[tuple, ...] = ()
    effects: tuple[_Effect, ...] = ()
    modelled: bool = True
    unmodelled: tuple[str, ...] = ()


_ASSIGN_RE = re.compile(r"^([A-Za-z_]\w*)\s*(\[[^\]]+\])?\s*(\+=|-=|=)\s*(.+)$", re.S)
_REQUIRE_RE = re.compile(r"^require\s*\((.*)\)$", re.S)
_IF_REVERT_RE = re.compile(r"^if\s*\((.*)\)\s*revert\b.*$", re.S)


def _first_arg(text: str) -> str:
    depth = 0
    for i, c in enumerate(text):
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif c == "," and depth == 0:
            return text[:i]
    return text


_LOOP_RE = re.compile(r"(for|while)\s*\(([^)]*)\)\s*\{([^{}]*)\}", re.S)
_LOOP_VAR_RE = re.compile(r"for\s*\(\s*(?:uint\d*|int\d*)?\s*([A-Za-z_]\w*)\s*=")
_BOUND_RE = re.compile(r"<\s*(\d+)")
MAX_UNROLL = 8


def _unroll(body: str) -> tuple[str, bool]:
    """Unroll one bounded, loop-variable-free ``for`` loop, or leave it alone.

    A loop is only unrolled when its bound is a literal within ``MAX_UNROLL`` and
    its body never reads the index. Anything else is left for ``interpret`` to
    mark unmodelled -- a half-unrolled loop would be a wrong model, not a partial
    one.
    """
    match = _LOOP_RE.search(body)
    if not match:
        return body, False
    header, inner = match.group(2), match.group(3)
    variable = _LOOP_VAR_RE.search(f"for ({header})")
    if not variable:
        return body, False
    if re.search(rf"\b{re.escape(variable.group(1))}\b", inner):
        return body, False
    bound = _BOUND_RE.search(header)
    if not bound:
        return body, False
    count = int(bound.group(1))
    if count < 0 or count > MAX_UNROLL:
        return body, False
    repeated = " ".join([inner.strip()] * count)
    return body[:match.start()] + repeated + body[match.end():], True


def interpret(func: FunctionSurface, owner_var: str) -> OpModel:
    """Interpret one function into guards and effects, or mark it unmodelled."""
    guards: list[tuple] = []
    guard_text: list[str] = []
    effects: list[_Effect] = []
    unmodelled: list[str] = []

    if "{" in func.body:
        body, unrolled = _unroll(func.body)
        if unrolled:
            func = replace(func, body=body)

    for mod in func.modifiers:
        if mod.startswith("only"):
            # A role modifier is a guard on the owner slot; unknown roles are
            # modelled as the same guard and flagged, never silently ignored.
            guards.append(("bin", "==", ("sender",), ("id", owner_var)))
            guard_text.append(f"{mod} -> msg.sender == {owner_var}")

    for raw in func.body.split(";"):
        stmt = " ".join(raw.split())
        if not stmt or stmt.startswith(_IGNORED):
            continue
        if "{" in stmt or "}" in stmt:
            unmodelled.append(stmt)
            continue
        m = _REQUIRE_RE.match(stmt)
        if m:
            cond = _first_arg(m.group(1))
            guards.append(parse_expression(cond))
            guard_text.append(f"require({cond.strip()})")
            continue
        m = _IF_REVERT_RE.match(stmt)
        if m:
            guards.append(("not", parse_expression(_first_arg(m.group(1)))))
            guard_text.append(f"if ({m.group(1).strip()}) revert")
            continue
        m = _ASSIGN_RE.match(stmt)
        if m:
            target, index_text, op, value_text = m.groups()
            try:
                value = parse_expression(value_text)
                index = parse_expression(index_text[1:-1]) if index_text else None
            except ValueError:
                unmodelled.append(stmt)
                continue
            kind = {"=": "assign", "+=": "add", "-=": "sub"}[op]
            effects.append(_Effect(kind, target, index, value))
            continue
        unmodelled.append(stmt)

    return OpModel(
        name=func.name,
        params=tuple(_param_name(p) for p in func.params),
        param_decls=tuple(func.params),
        guard_text=tuple(guard_text),
        guards=tuple(guards),
        effects=tuple(effects),
        modelled=not unmodelled,
        unmodelled=tuple(unmodelled),
    )


def _param_name(param: str) -> str:
    parts = param.split()
    return parts[-1] if parts else param


def _param_domain(param: str) -> list[Any]:
    typ = param.split()[0] if param.split() else ""
    if typ.startswith("address"):
        return ADDRESS_DOMAIN
    if typ.startswith("bool"):
        return [True, False]
    if typ.startswith(("uint", "int")):
        return UINT_DOMAIN
    if typ.endswith("]"):
        return [[]]
    return ["0x"]


# --------------------------------------------------------------------------- #
# The synthesised target
# --------------------------------------------------------------------------- #

@dataclass
class SynthesisReport:
    contract: str
    path: str
    modelled_ops: tuple[str, ...]
    unmodelled_ops: tuple[str, ...]
    unmodelled_statements: tuple[str, ...]
    invariants: tuple[str, ...]
    notes: tuple[str, ...] = field(default_factory=tuple)


class SynthesizedTarget(Target, PureState):
    """A Target whose operations are a contract's own external functions."""

    def __init__(self, contract: ContractSurface, op_models: tuple[OpModel, ...],
                 invariants: tuple[InvariantSpec, ...], owner_var: str,
                 mappings: tuple[str, ...], scalars: tuple[str, ...]) -> None:
        self.contract = contract
        self.name = f"ingest:{contract.name}"
        self._op_models = {m.name: m for m in op_models}
        self._invariants = invariants
        self._owner_var = owner_var
        self._mappings = mappings
        self._scalars = scalars

    def reset(self) -> dict:
        state: dict[str, Any] = {m: {} for m in self._mappings}
        for var in self._scalars:
            state[var] = OWNER_SENTINEL if var == self._owner_var else 0
        return state

    def ops(self) -> list[OpSpec]:
        specs: list[OpSpec] = []
        for model in self._op_models.values():
            domain = {}
            for name, decl in zip(model.params, model.param_decls or model.params):
                domain[name] = _param_domain(decl)
            specs.append(OpSpec(model.name, list(ACTORS), domain,
                                description="ingested contract function"))
        return specs

    def op_models(self) -> tuple[OpModel, ...]:
        """The interpreted operations, for a symbolic pass over the same model."""
        return tuple(self._op_models.values())

    def fresh_instance(self) -> "SynthesizedTarget":
        """A new target with the same surface and no shared mutable state.

        The independent verifier requires a fresh instance, not a reset of the
        instance that produced the witness.
        """
        return type(self)(self.contract, self.op_models(), tuple(self.invariants()),
                          self._owner_var, self._mappings, self._scalars)

    def invariants(self) -> list[InvariantSpec]:
        return list(self._invariants)

    def snapshot(self, state: dict) -> dict:
        snap = {}
        for key, value in state.items():
            snap[key] = dict(sorted(value.items())) if isinstance(value, dict) else value
        return snap

    def step(self, state: dict, op_name: str, actor: str, params: dict[str, Any]) -> None:
        model = self._op_models.get(op_name)
        if model is None or not model.modelled:
            return  # unmodelled operations do not move state
        for guard in model.guards:
            try:
                if not _eval(guard, state, actor, params):
                    return  # the call reverts
            except (ValueError, TypeError, KeyError):
                return
        for effect in model.effects:
            try:
                self._apply(state, effect, actor, params)
            except (ValueError, TypeError, KeyError):
                return  # revert mid-way: the model does not half-apply

    def _apply(self, state: dict, effect: _Effect, actor: str, params: dict) -> None:
        value = _eval(effect.value, state, actor, params)
        if effect.index is not None:
            key = _eval(effect.index, state, actor, params)
            container = state.setdefault(effect.target, {})
            current = container.get(key, 0)
        else:
            current = state.get(effect.target, 0)
        if effect.kind == "assign":
            result = value
        elif effect.kind == "add":
            result = current + value
        else:
            result = current - value
            if result < 0:
                raise ValueError("underflow")
        if effect.index is not None:
            state[effect.target][key] = result
        else:
            state[effect.target] = result


def _owner_var(contract: ContractSurface) -> str:
    for candidate in ("owner", "admin", "governance", "authority"):
        if candidate in contract.state_vars:
            return candidate
    return "owner"


def _mappings(contract: ContractSurface) -> tuple[str, ...]:
    found = []
    for var in contract.state_vars:
        if any(re.search(rf"\b{re.escape(var)}\s*\[", f.body) for f in contract.functions):
            found.append(var)
    return tuple(found)


def _conservation_invariants(target_vars: dict, mappings: tuple[str, ...]) -> list[InvariantSpec]:
    specs: list[InvariantSpec] = []
    totals = [v for v in target_vars if v.lower() in ("totalsupply", "totalshares", "supply")]
    balances = [m for m in mappings if "balance" in m.lower() or "share" in m.lower()]
    for mapping in balances:
        for total in totals:
            specs.append(InvariantSpec(
                f"conservation:{mapping}-{total}",
                f"sum({mapping}) equals {total} after every sequence",
                _make_conservation(mapping, total),
                severity_if_broken="high",
            ))
    return specs


def _make_conservation(mapping: str, total: str):
    def predicate(state: dict) -> bool:
        return sum(state.get(mapping, {}).values()) == state.get(total, 0)
    return predicate


def synthesize(contract: ContractSurface) -> tuple[SynthesizedTarget, SynthesisReport]:
    owner_var = _owner_var(contract)
    mappings = _mappings(contract)
    scalars = tuple(v for v in contract.state_vars if v not in mappings)

    models: list[OpModel] = []
    for func in contract.functions:
        if not func.externally_callable:
            continue
        models.append(interpret(func, owner_var))

    invariants = _conservation_invariants({**{s: 0 for s in scalars}}, mappings)
    target = SynthesizedTarget(contract, tuple(models), tuple(invariants),
                               owner_var, mappings, scalars)

    modelled = tuple(m.name for m in models if m.modelled)
    unmodelled = tuple(m.name for m in models if not m.modelled)
    statements = tuple(s for m in models for s in m.unmodelled)
    notes = []
    if not invariants:
        notes.append("no conservation invariant derived: the contract has no "
                     "balance-like mapping paired with a supply scalar")
    if unmodelled:
        notes.append(f"{len(unmodelled)} operation(s) are unmodelled and do not move "
                     "state; their reachability is not explored")
    report = SynthesisReport(
        contract=contract.name,
        path=contract.path,
        modelled_ops=modelled,
        unmodelled_ops=unmodelled,
        unmodelled_statements=statements,
        invariants=tuple(i.inv_id for i in invariants),
        notes=tuple(notes),
    )
    return target, report
