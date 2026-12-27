"""Replace a composed protocol's token sub-target with a poisoned variant.

The composition is the point: only a callee can be re-pointed at a different
behaviour while the *caller's* code stays exactly as written, which is what makes
an environment assumption (a token that delivers what it was asked to) testable.
A single-contract model has no counterparty to swap and is refused rather than
guessed at.
"""

from __future__ import annotations

import copy
from typing import Any, Callable, Optional

from .variants import CounterpartyVariant


class ApplicabilityError(Exception):
    """The target has no counterparty this poison can act on."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _token_like(name: str) -> bool:
    low = name.lower()
    return "token" in low or "erc20" in low or "guest" in low or "asset" in low


def token_names(protocol: Any, explicit: Optional[tuple[str, ...]] = None
                ) -> tuple[str, ...]:
    """Which sub-targets are the token counterparty.

    An explicit list wins. Otherwise the composition's own ``assumed`` set (the
    interface it replaced with a canonical ERC20) is the strongest signal, and a
    token-shaped name is the fallback. A composition with no ``targets`` mapping
    is not a protocol and is refused.
    """
    targets = getattr(protocol, "targets", None)
    if not isinstance(targets, dict):
        raise ApplicabilityError(
            "the target is not a composed protocol (it has no sub-targets to "
            "re-point); an environment poison needs a counterparty call")
    if explicit:
        return tuple(name for name in explicit if name in targets)
    assumed = tuple(getattr(protocol, "assumed", ()) or ())
    named = tuple(name for name in targets if name in assumed)
    if named:
        return named
    shaped = tuple(name for name in targets if _token_like(name))
    if shaped:
        return shaped
    raise ApplicabilityError(
        "no token-like sub-target to re-point (looked for an assumed ERC20 or a "
        "token/asset-named contract); this protocol has no counterparty the "
        f"environment poison can act on: {sorted(targets)}")


def inject_token_variants(protocol: Any,
                          make_variant: Callable[[Any], CounterpartyVariant],
                          *, names: Optional[tuple[str, ...]] = None
                          ) -> tuple[Any, tuple[str, ...]]:
    """Deep-copy ``protocol`` and wrap each token sub-target.

    The returned object is an independent ``ProtocolTarget`` -- the original is
    never mutated, so a clean run and a poisoned run can be compared side by side.
    """
    chosen = token_names(protocol, names)
    if not chosen:
        raise ApplicabilityError("the named token sub-targets are not in the composition")
    poisoned = copy.deepcopy(protocol)
    for name in chosen:
        poisoned.targets[name] = make_variant(poisoned.targets[name])
    return poisoned, chosen


__all__ = ["ApplicabilityError", "inject_token_variants", "token_names"]
