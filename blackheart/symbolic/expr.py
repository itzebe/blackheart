"""A small, immutable integer/boolean expression AST."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Optional


class Expr:
    """Base class. Expressions are immutable and hashable."""


@dataclass(frozen=True)
class Const(Expr):
    value: Any


@dataclass(frozen=True)
class Var(Expr):
    name: str


@dataclass(frozen=True)
class Bin(Expr):
    op: str
    left: Expr
    right: Expr


@dataclass(frozen=True)
class Not(Expr):
    operand: Expr


@dataclass(frozen=True)
class BitNot(Expr):
    """Bitwise complement, masked to 256 bits on evaluation."""
    operand: Expr


@dataclass(frozen=True)
class Neg(Expr):
    operand: Expr


@dataclass(frozen=True)
class Index(Expr):
    """A mapping read: ``base[index]`` -- or ``base[index][second]`` when nested."""

    base: str
    index: Expr
    second: Optional[Expr] = None


def _is_key(value: Any) -> bool:
    """A mapping key that is a value, not a boolean flag."""
    return isinstance(value, (int, str)) and not isinstance(value, bool)


def _as_expr(value: Any) -> Expr:
    return value if isinstance(value, Expr) else Const(value)


def _bin(op: str, left: Any, right: Any) -> Expr:
    return Bin(op, _as_expr(left), _as_expr(right))


def eq(a, b) -> Expr: return _bin("==", a, b)
def ne(a, b) -> Expr: return _bin("!=", a, b)
def lt(a, b) -> Expr: return _bin("<", a, b)
def le(a, b) -> Expr: return _bin("<=", a, b)
def gt(a, b) -> Expr: return _bin(">", a, b)
def ge(a, b) -> Expr: return _bin(">=", a, b)
def and_(a, b) -> Expr: return _bin("&&", a, b)
def or_(a, b) -> Expr: return _bin("||", a, b)
def not_(a) -> Expr: return Not(_as_expr(a))
def bnot(a) -> Expr: return BitNot(_as_expr(a))
def implies(a, b) -> Expr: return or_(not_(a), b)


def free_vars(expr: Expr) -> set[str]:
    if isinstance(expr, Var):
        return {expr.name}
    if isinstance(expr, Bin):
        return free_vars(expr.left) | free_vars(expr.right)
    if isinstance(expr, (Not, Neg, BitNot)):
        return free_vars(expr.operand)
    if isinstance(expr, Index):
        names = {expr.base} | free_vars(expr.index)
        if expr.second is not None:
            names |= free_vars(expr.second)
        return names
    return set()


def subst(expr: Expr, env: dict[str, Expr]) -> Expr:
    """Replace free variables from ``env``, recursively."""
    if isinstance(expr, Var):
        return env.get(expr.name, expr)
    if isinstance(expr, Bin):
        return Bin(expr.op, subst(expr.left, env), subst(expr.right, env))
    if isinstance(expr, Not):
        return Not(subst(expr.operand, env))
    if isinstance(expr, BitNot):
        return BitNot(subst(expr.operand, env))
    if isinstance(expr, Neg):
        return Neg(subst(expr.operand, env))
    if isinstance(expr, Index):
        # A two-level mapping read (``allowance[from][spender]``) carries its
        # second key on the node. Rebuilding with the first key only turned
        # every allowance guard into a read of a variable that does not exist,
        # which the solver could only answer UNKNOWN -- so a ``transferFrom``
        # path was undecidable and the bridge missed witnesses the concrete
        # model replays.
        return Index(expr.base, subst(expr.index, env),
                     subst(expr.second, env) if expr.second is not None else None)
    return expr


def concretize_indices(expr: Expr) -> Expr:
    """Turn a mapping read with a concrete key into a state variable.

    ``Index("balances", Const("attacker"))`` becomes ``Var("balances[attacker]")``
    so the state substitution and the solver treat it like any other variable. A
    symbolic key stays an ``Index`` and the caller must report it unsupported.
    """
    if isinstance(expr, Index):
        index = concretize_indices(expr.index)
        second = (concretize_indices(expr.second)
                  if expr.second is not None else None)
        if isinstance(index, Const) and _is_key(index.value):
            if second is None:
                return Var(f"{expr.base}[{index.value}]")
            if isinstance(second, Const) and _is_key(second.value):
                return Var(f"{expr.base}[{index.value}][{second.value}]")
        return Index(expr.base, index, second)
    if isinstance(expr, Bin):
        return Bin(expr.op, concretize_indices(expr.left), concretize_indices(expr.right))
    if isinstance(expr, Not):
        return Not(concretize_indices(expr.operand))
    if isinstance(expr, BitNot):
        return BitNot(concretize_indices(expr.operand))
    if isinstance(expr, Neg):
        return Neg(concretize_indices(expr.operand))
    return expr


def eval_expr(expr: Expr, env: dict[str, Any]) -> Any:
    if isinstance(expr, Const):
        return expr.value
    if isinstance(expr, Var):
        if expr.name not in env:
            raise KeyError(f"unbound variable {expr.name!r}")
        return env[expr.name]
    if isinstance(expr, Not):
        return not eval_expr(expr.operand, env)
    if isinstance(expr, BitNot):
        return (~eval_expr(expr.operand, env)) & ((1 << 256) - 1)
    if isinstance(expr, Neg):
        return -eval_expr(expr.operand, env)
    if isinstance(expr, Index):
        key = eval_expr(expr.index, env)
        name = f"{expr.base}[{key}]"
        if name not in env:
            raise KeyError(f"unbound mapping slot {name!r}")
        return env[name]
    if isinstance(expr, Bin):
        left = eval_expr(expr.left, env)
        right = eval_expr(expr.right, env)
        op = expr.op
        if op == "&&": return bool(left) and bool(right)
        if op == "||": return bool(left) or bool(right)
        if op == "==": return left == right
        if op == "!=": return left != right
        if op == "<": return left < right
        if op == "<=": return left <= right
        if op == ">": return left > right
        if op == ">=": return left >= right
        if op == "+": return left + right
        if op == "-": return left - right
        if op == "*": return left * right
        if op == "/":
            if right == 0:
                raise ZeroDivisionError("division by zero")
            return left // right
        if op == "%":
            if right == 0:
                raise ZeroDivisionError("modulo by zero")
            return left % right
        if op == "<<":
            return 0 if right >= 256 else ((left & ((1 << 256) - 1)) << right) & ((1 << 256) - 1)
        if op == ">>":
            return 0 if right >= 256 else (left & ((1 << 256) - 1)) >> right
        if op == ">>>":
            v = left & ((1 << 256) - 1)
            signed = v - (1 << 256) if v >> 255 else v
            if right >= 256:
                return ((1 << 256) - 1) if signed < 0 else 0
            return (signed >> right) & ((1 << 256) - 1)
        if op == "&": return left & right
        if op == "|": return left | right
        if op == "^": return left ^ right
    raise ValueError(f"cannot evaluate {expr!r}")


def evaluate_all(exprs: Iterable[Expr], env: dict[str, Any]) -> bool:
    return all(bool(eval_expr(e, env)) for e in exprs)


def expr_text(expr: Any) -> str:
    """Render an expression for a diagnostic (``(x * y) > 5``)."""
    if isinstance(expr, Const):
        return str(expr.value)
    if isinstance(expr, Var):
        return expr.name
    if isinstance(expr, Bin):
        return f"({expr_text(expr.left)} {expr.op} {expr_text(expr.right)})"
    if isinstance(expr, Not):
        return f"!{expr_text(expr.operand)}"
    if isinstance(expr, BitNot):
        return f"~{expr_text(expr.operand)}"
    if isinstance(expr, Neg):
        return f"-{expr_text(expr.operand)}"
    if isinstance(expr, Index):
        text = f"{expr.base}[{expr_text(expr.index)}]"
        return text + (f"[{expr_text(expr.second)}]" if expr.second is not None else "")
    return repr(expr)
