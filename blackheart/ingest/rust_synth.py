"""A narrow Rust/Substrate pallet synthesiser.

It models one shape: a pallet whose storage is a ``Total`` ``StorageValue`` and a
``Balances`` ``StorageMap``, and whose dispatchables move value between accounts
with checked arithmetic. That shape carries the most common Substrate accounting
bug -- a credit with no matching debit -- so the certifier can break it.

Everything outside the shape is ``UNMODELLED`` and named: the synthesiser never
guesses a statement it cannot read. It is a **reference model of the accounting
shape**, not the chain: the initial balances are declared, not read from storage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

from ..invariants.engine import InvariantSpec, OpSpec, PureState

ACCOUNTS = ("alice", "bob")
INITIAL_BALANCE = 100
AMOUNT_DOMAIN = (1, 2, 5, 10, 100)

_STORAGE_VALUE = "Total"
_STORAGE_MAP = "Balances"
_INT_TYPE = re.compile(r"^(u\d+|i\d+|Balance|BalanceOf<[^>]+>)$")
_LITERAL = re.compile(r"^(\d+)(?:u\d+|i\d+)?$")


class Revert(Exception):
    """A guard or a checked operation failed; the call rolls back."""


# --------------------------------------------------------------------------- #
# Text helpers
# --------------------------------------------------------------------------- #

def _find_top(text: str, needle: str) -> int:
    depth = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and text.startswith(needle, i):
            return i
        i += 1
    return -1


def _split_top(text: str, sep: str) -> list[str]:
    parts, start, depth, i = [], 0, 0, 0
    while i < len(text):
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and text.startswith(sep, i):
            parts.append(text[start:i])
            i += len(sep)
            start = i
            continue
        i += 1
    parts.append(text[start:])
    return parts


def _strip_outer(text: str) -> str:
    text = text.strip()
    while text.startswith("(") and text.endswith(")"):
        depth = 0
        for i, ch in enumerate(text):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i != len(text) - 1:
                    return text
        text = text[1:-1].strip()
    return text


def _strip_ok_or(text: str) -> str:
    idx = _find_top(text, ".ok_or(")
    if idx != -1:
        text = text[:idx]
    text = text.strip()
    if text.endswith("?"):
        text = text[:-1].strip()
    return text


# --------------------------------------------------------------------------- #
# Expressions
# --------------------------------------------------------------------------- #

def _parse_atom(text: str, env: dict[str, Any]) -> tuple:
    text = _strip_outer(text)
    m = _LITERAL.match(text)
    if m:
        return ("num", int(m.group(1)))
    for prefix in ("Self::balance(", f"{_STORAGE_MAP}::<T>::get("):
        if text.startswith(prefix) and text.endswith(")"):
            inner = text[len(prefix):-1]
            return ("read_balance", _acct(inner, env))
    if text in ("Self::total()", f"{_STORAGE_VALUE}::<T>::get()"):
        return ("read_total",)
    if text in env:
        return ("var", text)
    raise ValueError(f"unsupported expression: {text}")


def _parse_value(text: str, env: dict[str, Any]) -> tuple:
    text = _strip_ok_or(_strip_outer(text))
    # `BASE.checked_add(ARG)` / `BASE.checked_sub(ARG)`; the base is the first
    # atom and the argument is parsed the same way. A nested chain is refused
    # rather than mis-split.
    m = re.match(r"^(?P<base>.+?)\.checked_(?P<op>add|sub)\((?P<arg>.*)\)$", text)
    if m:
        base = _parse_atom(m.group("base"), env)
        arg = _parse_value(m.group("arg"), env)
        return (m.group("op"), base, arg)
    return _parse_atom(text, env)


def _acct(text: str, env: dict[str, Any]) -> str:
    name = text.strip().lstrip("&").strip()
    if env.get(name) == "account":
        return name
    raise ValueError(f"unsupported account expression: {text}")


def _eval(expr: tuple, env: dict[str, Any], state: dict[str, Any]) -> int:
    kind = expr[0]
    if kind == "num":
        return expr[1]
    if kind == "var":
        value = env.get(expr[1])
        if not isinstance(value, int):
            raise ValueError(f"parameter {expr[1]} is not a number")
        return value
    if kind == "read_balance":
        return state["balances"].get(_resolve_acct(expr[1], env), 0)
    if kind == "read_total":
        return state["total"]
    if kind in ("add", "sub"):
        left = _eval(expr[1], env, state)
        right = _eval(expr[2], env, state)
        result = left + right if kind == "add" else left - right
        if result < 0:
            raise Revert("underflow")
        return result
    raise ValueError(f"unsupported expression node: {kind}")


def _resolve_acct(name: str, env: dict[str, Any]) -> str:
    value = env.get(name)
    if isinstance(value, str):
        return value
    raise ValueError(f"account {name} is not bound")


# --------------------------------------------------------------------------- #
# Statements
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class _Program:
    actions: tuple
    param_names: tuple[str, ...]


def _parse_condition(text: str, env: dict[str, Any]) -> tuple:
    for op in (">=", "<=", "==", ">", "<"):
        parts = _split_top(text, op)
        if len(parts) == 2:
            return (op, _parse_value(parts[0], env), _parse_value(parts[1], env))
    raise ValueError(f"unsupported guard: {text}")


def _parse_statement(stmt: str, env: dict[str, Any]) -> Optional[tuple]:
    stmt = " ".join(stmt.split())
    if not stmt or stmt.startswith("Ok("):
        return None
    m = re.match(r"^let\s+(\w+)\s*=\s*ensure_signed\(origin\)\?$", stmt)
    if m:
        env[m.group(1)] = "account"
        return ("signed", m.group(1))
    if stmt == "ensure_signed(origin)?":
        return ("signed", "")
    m = re.match(r"^ensure!\((?P<inner>.*)\)$", stmt)
    if m:
        condition = _split_top(m.group("inner"), ",")[0]
        return ("guard", _parse_condition(condition, env))
    m = re.match(r"^let\s+(?P<name>\w+)\s*=\s*(?P<value>.+)$", stmt)
    if m:
        env[m.group("name")] = "value"
        return ("bind", m.group("name"), _parse_value(m.group("value"), env))
    for prefix in ("Self::set_balance(", f"{_STORAGE_MAP}::<T>::insert("):
        if stmt.startswith(prefix) and stmt.endswith(")"):
            args = _split_top(stmt[len(prefix):-1], ",")
            if len(args) != 2:
                raise ValueError(f"expected two arguments: {stmt}")
            return ("set_balance", _acct(args[0], env),
                    _parse_value(args[1], env))
    for prefix in ("Self::set_total(", f"{_STORAGE_VALUE}::<T>::put("):
        if stmt.startswith(prefix) and stmt.endswith(")"):
            return ("set_total", _parse_value(stmt[len(prefix):-1], env))
    m = re.match(r"^" + _STORAGE_VALUE + r"::<T>::mutate\(\|t\|\s*\*t\s*\+=\s*(?P<value>.*)\)$",
                 stmt)
    if m:
        return ("add_total", _parse_value(m.group("value"), env))
    raise ValueError(f"unsupported statement: {stmt}")


def _parse_function(func: Any) -> tuple[_Program, tuple[tuple[str, str], ...]]:
    raw = (func.signature.split("(", 1)[1].split(")", 1)[0]
           if "(" in func.signature else "")
    decls = [d for d in _split_top(raw, ",") if d.strip()]
    if not decls:
        raise ValueError("no parameters")
    params: list[tuple[str, str]] = []
    for decl in decls[1:]:  # drop `origin`
        name, _, ty = decl.partition(":")
        name, ty = name.strip(), ty.strip()
        if not name:
            raise ValueError("unnamed parameter")
        params.append((name, ty))
    env: dict[str, Any] = {"origin": "actor"}
    for name, ty in params:
        env[name] = "account" if "AccountId" in ty else "value"
    actions: list[tuple] = []
    for stmt in _split_top(func.body.strip().strip("{}"), ";"):
        action = _parse_statement(stmt, env)
        if action is not None:
            actions.append(action)
    return _Program(tuple(actions), tuple(p[0] for p in params)), tuple(params)


# --------------------------------------------------------------------------- #
# The target
# --------------------------------------------------------------------------- #

def _conservation(state: dict[str, Any]) -> bool:
    return sum(state["balances"].values()) == state["total"]


def _non_negative(state: dict[str, Any]) -> bool:
    return all(value >= 0 for value in state["balances"].values())


class PalletTarget(PureState):
    """An executable reference model of a pallet's balance accounting."""

    name = "rust-pallet"

    def __init__(self, name: str, programs: dict[str, _Program],
                 ops: tuple[OpSpec, ...]) -> None:
        self.name = name
        self._programs = programs
        self._ops = ops

    def reset(self) -> dict[str, Any]:
        return {
            "balances": {a: INITIAL_BALANCE for a in ACCOUNTS},
            "total": INITIAL_BALANCE * len(ACCOUNTS),
        }

    def ops(self) -> list[OpSpec]:
        return list(self._ops)

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec("conservation", "sum(balances) == total", _conservation),
            InvariantSpec("non-negative", "no balance is negative", _non_negative),
        ]

    def snapshot(self, state: Any) -> dict[str, Any]:
        return {"balances": dict(state["balances"]), "total": state["total"]}

    def step(self, state: Any, op_name: str, actor: str,
             params: dict[str, Any]) -> None:
        program = self._programs.get(op_name)
        if program is None:
            return
        env: dict[str, Any] = {"origin": actor, "who": actor}
        for name in program.param_names:
            if name in params:
                env[name] = params[name]
        new = {"balances": dict(state["balances"]), "total": state["total"]}
        try:
            for action in program.actions:
                self._apply(action, env, new)
        except (Revert, ValueError):
            return  # a failed guard or checked op rolls the call back
        state["balances"] = new["balances"]
        state["total"] = new["total"]

    def _apply(self, action: tuple, env: dict[str, Any],
               state: dict[str, Any]) -> None:
        kind = action[0]
        if kind == "signed":
            if action[1]:
                env[action[1]] = env["who"]
            return
        if kind == "guard":
            op, left, right = action[1]
            a, b = _eval(left, env, state), _eval(right, env, state)
            ok = {">": a > b, ">=": a >= b, "==": a == b,
                  "<": a < b, "<=": a <= b}[op]
            if not ok:
                raise Revert("guard")
            return
        if kind == "bind":
            env[action[1]] = _eval(action[2], env, state)
            return
        if kind == "set_balance":
            state["balances"][_resolve_acct(action[1], env)] = _eval(
                action[2], env, state)
            return
        if kind == "set_total":
            state["total"] = _eval(action[1], env, state)
            return
        if kind == "add_total":
            state["total"] += _eval(action[1], env, state)
            return
        raise ValueError(f"unsupported action: {kind}")


@dataclass
class PalletSynthesis:
    target: Optional[PalletTarget] = None
    modelled: tuple[str, ...] = ()
    unmodelled: tuple[tuple[str, str], ...] = ()
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "target": self.target.name if self.target else "",
            "modelled": list(self.modelled),
            "unmodelled": [{"function": n, "reason": r}
                           for n, r in self.unmodelled],
            "notes": list(self.notes),
        }


def synthesize_pallet(report: Any) -> PalletSynthesis:
    """Build a :class:`PalletTarget` from a ``RustSurfaceReport``.

    A pallet without a ``Total`` value and a ``Balances`` map is not this shape,
    and every dispatchable is returned as ``unmodelled`` with its reason.
    """
    synthesis = PalletSynthesis()
    modules = [m for m in getattr(report, "modules", ())
               if _STORAGE_VALUE in m.storage_items
               and _STORAGE_MAP in m.storage_items]
    if not modules:
        synthesis.notes.append(
            "not the Total/Balances accounting shape; no pallet was modelled")
        for module in getattr(report, "modules", ()):
            for func in module.dispatchables:
                synthesis.unmodelled += ((func.name,
                                          "pallet has no Total value and Balances map"),)
        return synthesis

    programs: dict[str, _Program] = {}
    ops: list[OpSpec] = []
    for module in modules:
        for func in module.dispatchables:
            try:
                program, params = _parse_function(func)
            except ValueError as exc:
                synthesis.unmodelled += ((func.name, str(exc)),)
                continue
            domain: dict[str, list[Any]] = {}
            bad = ""
            for name, ty in params:
                if "AccountId" in ty:
                    domain[name] = list(ACCOUNTS)
                elif _INT_TYPE.match(ty):
                    domain[name] = list(AMOUNT_DOMAIN)
                else:
                    bad = f"unsupported parameter type {ty} for {name}"
                    break
            if bad:
                synthesis.unmodelled += ((func.name, bad),)
                continue
            programs[func.name] = program
            ops.append(OpSpec(func.name, ["attacker"], domain,
                              description=f"{module.path}:{func.line}"))
            synthesis.modelled += (func.name,)

    if not ops:
        synthesis.notes.append("no dispatchable could be modelled")
        return synthesis
    synthesis.target = PalletTarget(f"pallet:{modules[0].name}", programs,
                                     tuple(ops))
    synthesis.notes.append(
        "reference model of the pallet's balance accounting; initial balances "
        "are declared (100 per account), not read from storage")
    return synthesis
