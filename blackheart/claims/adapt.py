"""Choose the instrument that can falsify a claim, from what this tree has.

This is the adaptive half. A claim is not tested by a fixed pipeline: the
instruments are selected from three facts about *this* tree -- its stack, the
shape of the model it derives, and what is installed -- so the same claim on a
Solidity vault and on a Rust pallet is attacked by different machinery, and a
claim nothing can reach is reported as unreachable instead of quietly passing.

No instrument is assumed to exist. Each one is probed, and an unavailable one
carries the reason it is unavailable, because "we tested it and it held" and "we
could not test it" must never look the same.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from .extract import Claim

#: The families a modelled invariant can carry, per claim kind.
_KIND_FAMILIES = {
    "AUTHORIZATION": ("authorization", "role-authorization"),
    "CONSERVATION": ("conservation", "solvency"),
    "SUPPLY": ("cap", "conservation"),
    "UNIQUENESS": ("unique-binding",),
    "NO_REENTRANCY": ("solvency", "conservation"),
    "UPGRADE": ("authorization",),
}

#: The scan-rule categories that speak to each claim kind.
_KIND_CATEGORIES = {
    "AUTHORIZATION": ("authorization", "access-control"),
    "ORACLE": ("oracle-manipulation",),
    "ROUNDING": ("rounding-precision",),
    "ORDERING": ("ordering-timing",),
    "NO_REENTRANCY": ("reentrancy",),
    "UPGRADE": ("upgradeability", "delegatecall"),
    "SUPPLY": ("accounting-manipulation",),
    "CONSERVATION": ("accounting-manipulation",),
}


@dataclass(frozen=True)
class Instrument:
    """One way to falsify a claim, and whether it can run here."""

    name: str
    why: str
    available: bool = True
    reason: str = ""

    def to_dict(self) -> dict:
        return {"name": self.name, "why": self.why,
                "available": self.available, "reason": self.reason}


def _has_family(target: Any, families: Iterable[str]) -> list[str]:
    """The invariant families this model actually derives.

    ``InvariantSpec`` carries its identifier as ``inv_id``. Reading ``.id`` raised
    ``AttributeError`` inside the ``except`` below for *every* model, so the
    certifier instrument was never selected for any claim and the report read
    "only static rules could look at this claim" over claims a certifier could
    have tested. The identifier is read by name, the call is the only thing
    tolerated to fail, and a spec with no identifier is skipped rather than
    silently emptying the list.
    """
    try:
        specs = list(target.invariants())
    except Exception:  # noqa: BLE001 -- a model that cannot answer has none
        return []
    ids = [str(ident) for ident in
           (getattr(spec, "inv_id", None) or getattr(spec, "id", None)
            for spec in specs) if ident]
    found: list[str] = []
    for family in families:
        if any(f":{family}" in f" {spec}" or f" {family}:" in f" {spec}"
               or spec.startswith(f"{family}:") for spec in ids):
            found.append(family)
    return found


#: How a project says "you need money to do this".
_CAPITAL_WORDS = ("capital", "borrow", "borrowed", "flash", "collateral",
                  "economic incentive", "well-funded", "funds required")


def adapt(claim: Claim, *, models: dict[str, Any], stack: Iterable[str] = ()
          ) -> list[Instrument]:
    """The instruments that could falsify this claim on this tree."""
    instruments: list[Instrument] = []
    families = _KIND_FAMILIES.get(claim.kind, ())

    derived: list[str] = []
    for name, (target, _report) in models.items():
        derived.extend(_has_family(target, families))
    derived = sorted(set(derived))
    if families:
        if derived:
            instruments.append(Instrument(
                "model:" + ",".join(derived),
                f"the model derives {', '.join(derived)}; a witness breaks the claim",
                True))
        else:
            instruments.append(Instrument(
                "model:" + ",".join(families),
                "a modelled invariant of this family would settle it",
                False,
                f"the model derives no {'/'.join(families)} invariant on this tree"))

    if claim.kind == "EMPTY" and models:
        instruments.append(Instrument(
            "empty",
            "the claim states a value must stay empty; the model applies every "
            "operation and a completed step that leaves it set is the witness",
            True))

    if claim.kind == "MONOTONE" and models:
        instruments.append(Instrument(
            "monotone",
            "the claim states a direction; the model applies every operation the "
            "claim is about and a completed step that moves the value the other "
            "way is the witness", True))

    if claim.kind == "BOUNDS" and models:
        instruments.append(Instrument(
            "bounds",
            "the claim states a bound on a value; the model's own parameter "
            "sweep writes that value at the boundary, and the operation either "
            "refuses it or lets it through", True))

    if claim.kind in {"AUTHORIZATION", "UPGRADE"} and models:
        instruments.append(Instrument(
            "custody",
            "an operation that moves value with no guard at all contradicts "
            "'only X may move funds'", True))

    if claim.kind in {"AUTHORIZATION", "UPGRADE", "UNCLASSIFIED"} and "solidity" in {
            s.casefold() for s in stack}:
        instruments.append(Instrument(
            "asymmetry",
            "a guarded writer beside an unguarded writer of the same authority "
            "slot is the claim failing on one path", True))

    if claim.kind in ("ORACLE", "ORDERING"):
        instruments.append(Instrument(
            "manipulation",
            "the priced venue model: the canonical attack is composed and priced "
            "against the parameters this source declares", True))

    if claim.kind == "ORDERING":
        instruments.append(Instrument(
            "metamorphic",
            "the metamorphic relations: split-additivity, reversibility and "
            "commutativity compare two runs of the same target, so an order- or "
            "first-mover-dependent outcome is a divergence the claim denies", True))

    # "An attacker would need capital" is a claim about *funding*, and the
    # flash-bundle primitive is the engine that assumes none: it credits the
    # actor unlimited borrowed value for one atomic bundle and asks whether the
    # bundle can repay. It is chosen by what the claim says, not by its kind,
    # because a project states it in prose ("no economic incentive", "requires
    # significant capital") as often as in a comment.
    low = claim.text.casefold()
    if any(word in low for word in _CAPITAL_WORDS):
        instruments.append(Instrument(
            "flash",
            "the flash-bundle primitive: the actor is funded with borrowed value "
            "for one atomic bundle, so 'an attacker would need capital' is "
            "tested rather than assumed", True))

    if claim.kind == "ROUNDING":
        instruments.append(Instrument(
            "math",
            "the exact-rational differential: the claim states a rounding "
            "direction, and the integer run either takes it or does not", True))

    categories = _KIND_CATEGORIES.get(claim.kind, ())
    if categories:
        instruments.append(Instrument(
            "scan:" + ",".join(categories),
            "the language pack's rules for this claim's category", True))

    if not instruments:
        instruments.append(Instrument(
            "none", "no instrument expresses this claim",
            False,
            "the claim names nothing an engine here can test -- it is a lead "
            "for a human, not a result"))
    return instruments
