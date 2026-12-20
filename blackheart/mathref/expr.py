"""Two arithmetic semantics over one expression tree.

A contract's fixed-point maths is written once and read twice here: as Solidity
integers (truncating division, a 256-bit domain, revert on overflow) and as exact
rationals (:class:`fractions.Fraction`, division exact). The two runs of the same
formula are what make a *numerics-defined* invariant testable -- "the solver lands
on the curve", "a round trip never returns more than it brought", "a rounded-up
result is never below the exact value". A state machine cannot express any of
those, because the defect is in the arithmetic, not in the sequence.

Honest boundary: exact rationals model ``+ - * / **`` and comparisons. Bit
operations, shifts and modulo have no rational counterpart, so they raise
:class:`Unsupported` in exact mode -- the caller reports an unsupported input, it
never approximates.
"""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from typing import Any, Callable, Optional

UINT_BITS = 256
UINT_MOD = 1 << UINT_BITS
INT_MIN = -(1 << 255)
INT_MAX = (1 << 255) - 1

INT = "int"
EXACT = "exact"


class MathRevert(Exception):
    """The integer implementation reverted (division by zero, overflow, guard)."""


class Unsupported(Exception):
    """The exact reference cannot express this operation (bitwise, modulo, ...)."""


class Unknown(Exception):
    """An identifier the model did not bind."""


def div_trunc(left: int, right: int) -> int:
    """Solidity ``/`` truncates toward zero."""
    if right == 0:
        raise MathRevert("division by zero")
    quotient = abs(left) // abs(right)
    return -quotient if (left < 0) != (right < 0) else quotient


def mod_trunc(left: int, right: int) -> int:
    if right == 0:
        raise MathRevert("modulo by zero")
    return left - div_trunc(left, right) * right


def ceil_div(left: int, right: int) -> int:
    """``ceil(left / right)`` for non-negative integers."""
    if right == 0:
        raise MathRevert("division by zero")
    return -((-left) // right)


def exact_div(left: Any, right: Any) -> Fraction:
    """Exact division. ``int / int`` in Python is a *float*, which loses the
    precision the reference exists to provide."""
    return Fraction(left) / Fraction(right)


def _int_checked(value: int, wrap: bool, what: str, signed: bool = False) -> int:
    if signed:
        if wrap:
            return ((value - INT_MIN) % UINT_MOD) + INT_MIN
        if value < INT_MIN:
            raise MathRevert(f"{what}: underflow")
        if value > INT_MAX:
            raise MathRevert(f"{what}: overflow")
        return value
    if wrap:
        return value % UINT_MOD
    if value < 0:
        raise MathRevert(f"{what}: underflow")
    if value >= UINT_MOD:
        raise MathRevert(f"{what}: overflow")
    return value


def _signed_from_bits(value: int) -> int:
    """A 256-bit pattern read as two's complement."""
    bits = value & (UINT_MOD - 1)
    return bits - UINT_MOD if bits > INT_MAX else bits


@dataclass(frozen=True)
class Helper:
    """A named function the expression calls, as a formula."""

    name: str
    params: tuple[str, ...]
    body: str = ""


class Evaluator:
    """Evaluate an ingest expression tree in one arithmetic mode."""

    def __init__(self, *, mode: str, constants: Optional[dict[str, int]] = None,
                 helpers: Optional[dict[str, Helper]] = None,
                 wrap: bool = False, depth: int = 0,
                 signed: bool = False) -> None:
        if mode not in (INT, EXACT):
            raise ValueError(f"unknown arithmetic mode {mode!r}")
        self.mode = mode
        self.constants = dict(constants or {})
        self.helpers = dict(helpers or {})
        self.wrap = wrap
        self.depth = depth
        #: ``int256`` domain: two's-complement range, arithmetic right shift.
        self.signed = signed

    # -- public ---------------------------------------------------------- #
    def evaluate(self, node: tuple, env: dict[str, Any]) -> Any:
        if self.depth > 12:
            raise Unsupported("call depth")
        kind = node[0]
        if kind == "num":
            return self._number(node[1])
        if kind == "id":
            return self._identifier(node[1], env)
        if kind == "bin":
            return self._binary(node, env)
        if kind == "neg":
            value = self.evaluate(node[1], env)
            if self.mode == EXACT:
                return -value
            return _int_checked(-value, self.wrap, "unary minus", self.signed)
        if kind == "not":
            return not self.evaluate(node[1], env)
        if kind == "ternary":
            return (self.evaluate(node[2], env)
                    if self.evaluate(node[1], env)
                    else self.evaluate(node[3], env))
        if kind == "call":
            return self._call(node[1], node[2], env)
        if kind == "mcall":
            receiver, method, args = node[1], node[2], node[3]
            # ``a.add(b)`` is the library call ``add(a, b)``.
            if isinstance(receiver, tuple) and receiver[0] == "id":
                return self._call(method, ((("id", receiver[1]),) + tuple(args)), env)
            raise Unsupported(f"call on a non-identifier receiver: {method}")
        raise Unsupported(f"expression kind {kind!r}")

    # -- internals ------------------------------------------------------- #
    def _number(self, value: Any) -> Any:
        if self.mode == EXACT:
            return Fraction(value)
        return int(value)

    def _identifier(self, name: str, env: dict[str, Any]) -> Any:
        if name in env:
            return env[name]
        if name in self.constants:
            return self._number(self.constants[name])
        raise Unknown(name)

    def _binary(self, node: tuple, env: dict[str, Any]) -> Any:
        op = node[1]
        left = self.evaluate(node[2], env)
        if op == "&&" and not left:
            return False
        if op == "||" and bool(left):
            return True
        right = self.evaluate(node[3], env)
        if op in ("&&", "||"):
            return (bool(left) and bool(right)) if op == "&&" else (bool(left) or bool(right))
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
        if self.mode == EXACT:
            if op == "+":
                return left + right
            if op == "-":
                return left - right
            if op == "*":
                return left * right
            if op == "/":
                if right == 0:
                    raise MathRevert("division by zero")
                return exact_div(left, right)
            if op == "%":
                if right == 0:
                    raise MathRevert("modulo by zero")
                # The mathematical remainder: ``x - y * floor(x / y)``. For
                # integer inputs this is Solidity's ``%``; for a rational left
                # operand it is a declared extension, not a guess at EVM
                # semantics (the integer side is the one being judged).
                return left - right * (left // right)
            if op == "**":
                if right.denominator != 1 or right < 0:
                    raise Unsupported("fractional exponent")
                return left ** int(right)
            raise Unsupported(f"operator {op!r} has no exact counterpart")
        if op in ("+", "-", "*"):
            result = left + right if op == "+" else left - right if op == "-" else left * right
            return _int_checked(result, self.wrap, op, self.signed)
        if op == "**":
            if right < 0:
                raise MathRevert("negative exponent")
            if right > 256:
                raise MathRevert("exponent too large")
            return _int_checked(left ** right, self.wrap, op, self.signed)
        if op == "/":
            # ``INT_MIN / -1`` is the one division that overflows; routing it
            # through the range check gives Solidity's answer in both eras
            # (revert on 0.8, wrap to ``INT_MIN`` before it).
            return _int_checked(div_trunc(left, right), self.wrap, op, self.signed)
        if op == "%":
            return mod_trunc(left, right)
        if op == "<<":
            base = left if self.signed else left % UINT_MOD
            return _int_checked(base << right, self.wrap, op, self.signed) if right < 256 else 0
        if op == ">>":
            if right >= 256:
                return -1 if (self.signed and left < 0) else 0
            # Solidity's ``>>`` on ``int`` is an arithmetic shift; on ``uint`` it
            # is logical. Python's shift already does the former.
            return left >> right if self.signed else (left % UINT_MOD) >> right
        if op == "&":
            value = (left % UINT_MOD) & (right % UINT_MOD)
            return _signed_from_bits(value) if self.signed else value
        if op == "|":
            value = (left % UINT_MOD) | (right % UINT_MOD)
            return _signed_from_bits(value) if self.signed else value
        if op == "^":
            value = (left % UINT_MOD) ^ (right % UINT_MOD)
            return _signed_from_bits(value) if self.signed else value
        raise Unsupported(f"operator {op!r}")

    def _call(self, name: str, args: tuple, env: dict[str, Any]) -> Any:
        values = [self.evaluate(arg, env) for arg in args]
        builtin = self._builtin(name)
        if builtin is not None:
            return builtin(values)
        helper = self.helpers.get(name)
        if helper is None:
            raise Unknown(f"function {name}")
        if len(values) != len(helper.params):
            raise Unsupported(f"{name}: arity {len(values)} != {len(helper.params)}")
        if helper.body:
            inner = Evaluator(mode=self.mode, constants=self.constants,
                              helpers=self.helpers, wrap=self.wrap,
                              depth=self.depth + 1, signed=self.signed)
            return inner.evaluate(_parse(helper.body),
                                  dict(zip(helper.params, values)))
        raise Unsupported(f"helper {name} has no formula")

    def _builtin(self, name: str) -> Optional[Callable[[list], Any]]:
        exact = self.mode == EXACT

        def mul_div(v):
            if v[2] == 0:
                raise MathRevert("mulDiv denominator zero")
            return (exact_div(v[0] * v[1], v[2]) if exact
                    else div_trunc(v[0] * v[1], v[2]))

        def mul_div_up(v):
            if v[2] == 0:
                raise MathRevert("mulDiv denominator zero")
            return (exact_div(v[0] * v[1], v[2]) if exact
                    else ceil_div(v[0] * v[1], v[2]))

        def div_up(v):
            if v[1] == 0:
                raise MathRevert("division by zero")
            return exact_div(v[0], v[1]) if exact else ceil_div(v[0], v[1])

        def div_down(v):
            if v[1] == 0:
                raise MathRevert("division by zero")
            return exact_div(v[0], v[1]) if exact else div_trunc(v[0], v[1])

        def add(v):
            return (v[0] + v[1]) if exact else _int_checked(
                v[0] + v[1], self.wrap, "add", self.signed)

        def sub(v):
            return (v[0] - v[1]) if exact else _int_checked(
                v[0] - v[1], self.wrap, "sub", self.signed)

        def mul(v):
            return (v[0] * v[1]) if exact else _int_checked(
                v[0] * v[1], self.wrap, "mul", self.signed)

        def mulmod(v):
            if v[2] == 0:
                raise MathRevert("mulmod modulus zero")
            product = v[0] * v[1]
            # ``mulmod`` exists to avoid the 256-bit overflow, so the product is
            # not range-checked: only the remainder is in the domain.
            return (product - v[2] * (product // v[2])) if exact else mod_trunc(
                product, v[2])

        def addmod(v):
            if v[2] == 0:
                raise MathRevert("addmod modulus zero")
            total = v[0] + v[1]
            return (total - v[2] * (total // v[2])) if exact else mod_trunc(
                total, v[2])

        def integer_only(name, fn):
            def run(v):
                if exact:
                    raise Unsupported(f"{name} has no exact counterpart")
                return fn(v)
            return run

        def bit_not(v):
            return (~v[0]) % UINT_MOD

        def shl(v):
            return 0 if v[1] >= 256 else (v[0] % UINT_MOD) << v[1]

        def shr(v):
            return 0 if v[1] >= 256 else (v[0] % UINT_MOD) >> v[1]

        def sar(v):
            shift = min(v[1], 255)
            if self.signed:
                return v[0] >> shift
            if v[0] < 0:
                raise Unsupported("signed sar")
            return (v[0] % UINT_MOD) >> shift

        table = {
            "min": lambda v: min(v), "max": lambda v: max(v),
            "abs": lambda v: abs(v),
            "mulDiv": mul_div, "mulDivRoundingUp": mul_div_up,
            "divRoundingUp": div_up, "divRoundingDown": div_down,
            "add": add, "sub": sub, "mul": mul,
            "div": lambda v: (exact_div(v[0], v[1]) if exact
                              else div_trunc(v[0], v[1])),
            "mulmod": mulmod, "addmod": addmod,
            "not": integer_only("not", bit_not),
            "and": integer_only("and", lambda v: (v[0] % UINT_MOD) & (v[1] % UINT_MOD)),
            "or": integer_only("or", lambda v: (v[0] % UINT_MOD) | (v[1] % UINT_MOD)),
            "xor": integer_only("xor", lambda v: (v[0] % UINT_MOD) ^ (v[1] % UINT_MOD)),
            "shl": integer_only("shl", shl),
            "shr": integer_only("shr", shr),
            "sar": integer_only("sar", sar),
        }
        return table.get(name)


def _parse(text: str) -> tuple:
    from ..ingest.synthesize import parse_expression

    return parse_expression(text)
