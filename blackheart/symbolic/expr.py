"""A small, immutable integer/boolean expression AST."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable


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
class Neg(Expr):
    operand: Expr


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
def implies(a, b) -> Expr: return or_(not_(a), b)


def free_vars(expr: Expr) -> set[str]:
    if isinstance(expr, Var):
        return {expr.name}
    if isinstance(expr, Bin):
        return free_vars(expr.left) | free_vars(expr.right)
    if isinstance(expr, (Not, Neg)):
        return free_vars(expr.operand)
    return set()


def subst(expr: Expr, env: dict[str, Expr]) -> Expr:
    """Replace free variables from ``env``, recursively."""
    if isinstance(expr, Var):
        return env.get(expr.name, expr)
    if isinstance(expr, Bin):
        return Bin(expr.op, subst(expr.left, env), subst(expr.right, env))
    if isinstance(expr, Not):
        return Not(subst(expr.operand, env))
    if isinstance(expr, Neg):
        return Neg(subst(expr.operand, env))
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
    if isinstance(expr, Neg):
        return -eval_expr(expr.operand, env)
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
    raise ValueError(f"cannot evaluate {expr!r}")


def evaluate_all(exprs: Iterable[Expr], env: dict[str, Any]) -> bool:
    return all(bool(eval_expr(e, env)) for e in exprs)
