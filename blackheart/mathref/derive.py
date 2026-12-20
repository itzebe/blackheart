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

from .model import MathInvariant, MathModel

#: The ERC-4626 rounding table, by the function that applies it.
ROUNDING_BY_FUNCTION = {
    "converttoshares": "down",
    "converttoassets": "down",
    "previewdeposit": "down",
    "previewredeem": "down",
    "previewmint": "up",
    "previewwithdraw": "up",
    "sharesfor": "down",
    "assetsfor": "down",
}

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


def reference_ratio(result: str) -> Optional[str]:
    """The plain ratio the code's result biases, or ``None`` for another shape."""
    text = (result or "").strip()
    for pattern in (_ROUND_UP_ADD, _ROUND_UP_SUB, _ROUND_DOWN):
        match = pattern.match(text)
        if match:
            return f"{match.group('num').strip()} / {match.group('den').strip()}"
    return None


def derived_invariant(function: str, model: MathModel) -> Optional[MathInvariant]:
    """The rounding invariant the function's own name and shape imply, or ``None``."""
    direction = ROUNDING_BY_FUNCTION.get((function or "").lower())
    if not direction:
        return None
    reference = reference_ratio(model.result or "")
    if not reference:
        return None
    return MathInvariant(
        inv_id=f"{function.lower()}-rounds-{direction}",
        title=(f"{function} rounds {direction}: the integer result is "
               f"{'at most' if direction == 'down' else 'at least'} the exact ratio"),
        kind="rounding", expr=model.result, other=reference, direction=direction)
