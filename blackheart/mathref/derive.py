"""Derive a numeric invariant from a function's shape.

The one derivation with an external authority is the ERC-4626 rounding table: a
conversion rounds **down** and a charge rounds **up**. It is applied only to the
conversion shape -- a division-bearing result in a conversion-named function --
because a solver or an unrelated helper has no rounding direction to hold, and
asserting one there would invent a property.

The reference is the **plain ratio**, not the code's own expression: the code
*is* the rounding, so comparing it to its exact evaluation cannot see a bias
written into the formula (``(a * s + t - 1) / t`` is exact on both sides). The
two documented round-up spellings are rewritten to the ratio they bias; any other
shape derives nothing, and a function with no derived invariant is reported as
such rather than asserted against a property nobody declared.
"""

from __future__ import annotations

import re
from typing import Optional

from fractions import Fraction

from .model import Assign, Iterate, MathInvariant, MathModel

#: Functions whose documented behaviour is a rounding direction. The ERC-4626
#: names are the vault standard; the rest are the library spellings the standard
#: is written with (OpenZeppelin ``mulDiv`` rounds down, ``mulDivRoundingUp``
#: up; Solady ``fullMulDiv`` down) and the signed floor/ceil pair.
ROUNDING_BY_FUNCTION = {
    "converttoshares": "down",
    "converttoassets": "down",
    "previewdeposit": "down",
    "previewredeem": "down",
    "previewmint": "up",
    "previewwithdraw": "up",
    "sharesfor": "down",
    "assetsfor": "down",
    "muldiv": "down",
    "muldivdown": "down",
    "fullmuldiv": "down",
    "floordiv": "down",
    "divdown": "down",
    "divroundingdown": "down",
    "muldivup": "up",
    "muldivroundingup": "up",
    "ceildiv": "up",
    "divup": "up",
    "divroundingup": "up",
}

#: Function names that are an iterative solver. Only these get the convergence
#: invariant, because a fixed point is the property a solver owes and a plain
#: accumulator (``s = s + x``) does not.
SOLVER_NAMES = ("sqrt", "newton", "solve", "solver", "converge", "iterate",
                "calc", "get_y", "gety", "getamount", "getprice")

#: Where the table comes from, printed with every derived invariant.
ROUNDING_AUTHORITY = "ERC-4626 rounding table (conversions down, charges up)"

#: ``(num + den - 1) / den`` -- the common round-up spelling.
_ROUND_UP_ADD = re.compile(
    r"^\(\s*(?P<num>.+?)\s*\+\s*(?P<den>[A-Za-z_]\w*)\s*-\s*1\s*\)\s*/\s*(?P=den)$")
#: ``(num - 1) / den + 1`` -- the other documented round-up spelling.
_ROUND_UP_SUB = re.compile(
    r"^\(\s*(?P<num>.+?)\s*-\s*1\s*\)\s*/\s*(?P<den>[A-Za-z_]\w*)\s*\+\s*1$")
#: A plain division, already in the safe direction.
_ROUND_DOWN = re.compile(r"^(?P<num>.+?)\s*/\s*(?P<den>[A-Za-z_]\w*)$")


#: ``mulDiv(a, b, d)`` and its ceiling sibling: the plain ratio is ``a * b / d``.
_MULDIV_RATIO = re.compile(
    r"^(?:mulDiv|mulDivRoundingUp)\s*\(\s*(?P<a>[^,]+?)\s*,\s*(?P<b>[^,]+?)\s*,"
    r"\s*(?P<d>[^,()]+?)\s*\)$")


_MULDIV_EMBEDDED = re.compile(
    r"mulDiv(?:RoundingUp)?\s*\(\s*([^,()]+?)\s*,\s*([^,()]+?)\s*,\s*([^,()]+?)\s*\)")


def reference_ratio(result: str) -> Optional[str]:
    """The plain ratio the code's result biases, or ``None`` for another shape."""
    text = (result or "").strip()
    # ``b0 + mulDiv(alpha, supplySum, WAD)`` states its rounding *inside* a
    # larger expression: the reference is that same expression with the division
    # exact, which is what makes the bias visible.
    embedded = _MULDIV_EMBEDDED.sub(
        lambda m: f"(({m.group(1)}) * ({m.group(2)})) / ({m.group(3)})", text)
    if embedded != text:
        return embedded
    muldiv = _MULDIV_RATIO.match(text)
    if muldiv:
        return (f"{muldiv.group('a').strip()} * {muldiv.group('b').strip()} / "
                f"{muldiv.group('d').strip()}")
    for pattern in (_ROUND_UP_ADD, _ROUND_UP_SUB, _ROUND_DOWN):
        match = pattern.match(text)
        if match:
            return f"{match.group('num').strip()} / {match.group('den').strip()}"
    return None


def _result_division(model: MathModel) -> str:
    """The division the result is computed from.

    ``q = a / b; if (...) q -= 1; return q`` computes the division into a local
    and corrects it. The rounding direction is still the division's, so the
    reference is read from the assignment that wrote the result, not from the
    bare name.
    """
    result = (model.result or "").strip()
    if not re.fullmatch(r"[A-Za-z_]\w*", result):
        return result
    for step in reversed(model.steps):
        if isinstance(step, Assign) and step.name == result:
            return step.expr
    return result


def derived_invariant(function: str, model: MathModel) -> Optional[MathInvariant]:
    """The rounding invariant the function's own name and shape imply, or ``None``."""
    direction = ROUNDING_BY_FUNCTION.get((function or "").lower())
    if not direction:
        return None
    reference = reference_ratio(_result_division(model))
    if not reference:
        return None
    return MathInvariant(
        inv_id=f"{function.lower()}-rounds-{direction}",
        title=(f"{function} rounds {direction}: the integer result is "
               f"{'at most' if direction == 'down' else 'at least'} the exact ratio"),
        kind="rounding", expr=model.result, other=reference, direction=direction)


def solver_update(model: MathModel) -> Optional[tuple[str, str]]:
    """``(variable, update-expression)`` for a one-assignment convergence loop.

    The shape is the fixed-point iteration every numeric solver is written in:
    ``while (cond) { z = f(z); }``, where ``f`` reads ``z``. Two assignments in
    the body, or an update that does not read the variable it writes, is an
    accumulator or a two-variable method -- neither is a fixed point, so nothing
    is derived.
    """
    for step in model.steps:
        if not isinstance(step, Iterate) or len(step.body) != 1:
            continue
        assign = step.body[0]
        if not isinstance(assign, Assign):
            continue
        if not re.search(rf"\b{re.escape(assign.name)}\b", assign.expr):
            continue
        # The stop test must be about the same variable: ``while (z > f(z))`` is
        # a convergence loop, ``while (i < n) { s = s + x; }`` is an accumulator
        # and has no fixed point to owe.
        if not re.search(rf"\b{re.escape(assign.name)}\b", step.until):
            continue
        return assign.name, assign.expr
    return None


def derived_solver_invariant(function: str, model: MathModel
                             ) -> Optional[MathInvariant]:
    """The convergence invariant an iterative solver's own loop implies.

    A solver that stops before its update settles returns a number that is not
    the root it claims: the loop is the algorithm, so the property is "one more
    iteration moves the result by at most one". That is exactly the class a
    state machine cannot see and a rounding table does not cover.
    """
    if not any(token in (function or "").lower() for token in SOLVER_NAMES):
        return None
    shape = solver_update(model)
    if shape is None:
        return None
    variable, update = shape
    result = model.result or variable
    return MathInvariant(
        inv_id=f"{function.lower()}-converges",
        title=(f"{function} converges: one more iteration of its own update "
               f"moves the result by at most 1"),
        kind="fixed-point", expr=result, other=update, tol=Fraction(1))


def derived_sqrt_invariants(function: str, model: MathModel
                            ) -> tuple[MathInvariant, ...]:
    """The definition of an integer square root, when the name says it is one.

    ``z*z <= a < (z+1)*(z+1)`` is not a guess about the algorithm: it *is* what a
    floor square root means, so it catches a solver that stops before the root --
    the failure a convergence gap of one can hide.
    """
    if "sqrt" not in (function or "").lower():
        return ()
    if len(model.params) != 1:
        return ()
    argument = model.params[0].name
    z = model.result or "z"
    return (
        MathInvariant(
            inv_id=f"{function.lower()}-below-argument",
            title=f"{function}: the result squared never exceeds its argument",
            kind="bound", expr=f"{z} * {z}", other=argument),
        MathInvariant(
            inv_id=f"{function.lower()}-above-argument",
            title=(f"{function}: the next integer's square already exceeds the "
                   f"argument (the result is the floor root)"),
            kind="bound", expr=argument, other=f"({z} + 1) * ({z} + 1) - 1"),
    )


def derived_for(function: str, model: MathModel) -> tuple[MathInvariant, ...]:
    """Every invariant the function's name and shape imply."""
    rounding = derived_invariant(function, model)
    if rounding is not None:
        return (rounding,)
    sqrt = derived_sqrt_invariants(function, model)
    if sqrt:
        return sqrt
    solver = derived_solver_invariant(function, model)
    return (solver,) if solver is not None else ()
