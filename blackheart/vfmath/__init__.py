"""Value-function mathematics: falsify the arithmetic of a protocol's value map.

State machines reason about sequences; this reasons about the *shape* of
``x -> f(x)`` -- the response of a deposit/payout to its input. A tiered curve, a
zero-share issuance or a volume bonus is a property of that map, not a state
relation and not a rounding direction.

``sample`` reads the map from the model (running one operation per input from a
fresh state); ``properties`` checks monotonicity, positivity, homogeneity and
subadditivity; ``screen`` judges a violation against a control twin, so a break is
``VALIDATED`` only when the control's arithmetic is fair. A ``HOLDS`` is bounded by
the sampled grid, never a proof.
"""

from __future__ import annotations

from .engine import (
    DEFAULT_GRID,
    PROPERTIES,
    STATUSES,
    VERDICTS,
    Property,
    PropertyVerdict,
    ValueReport,
    properties,
    render,
    sample,
    screen,
)

__all__ = [
    "DEFAULT_GRID",
    "PROPERTIES",
    "STATUSES",
    "VERDICTS",
    "Property",
    "PropertyVerdict",
    "ValueReport",
    "properties",
    "render",
    "sample",
    "screen",
]
