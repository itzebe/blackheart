"""Model-level manipulation ideation: the catalog's families read from a Target.

The surface catalog (:mod:`blackheart.manipulation.match`) needs Solidity/Vyper
names, so it cannot run on a Rust, Anchor, JavaScript/TypeScript or Python model.
This layer reads the *model itself* -- the invariants the synthesiser derived and
the operations the target runs -- so manipulation ideation reaches every modelled
language.

A lead names a manipulation **mechanism** for a property the target already
declares, which is what makes it universal: the property is the model's own, so a
class nobody wrote a surface pattern for is still in the space. A lead is a
hypothesis about the model, never a finding.
"""

from __future__ import annotations

from typing import Any

#: ``invariant prefix -> (family, primitive, mechanism)``. The family is one of
#: :data:`blackheart.manipulation.catalog.FAMILIES`; the mechanism says *how* the
#: attacker makes the code release value or mis-account, and the invariant is the
#: property the lead would violate.
_FAMILIES: tuple[tuple[str, str, str, str], ...] = (
    ("role-authorization", "authorization", "role-escalation",
     "an actor grants itself a role it does not hold and acts through it"),
    ("unique-binding", "accounting", "identity-binding",
     "one handle resolves to two owners, so one position pays twice"),
    ("authorization", "authorization", "unguarded-authority-write",
     "an unprivileged actor writes an authority slot the deployment guarded"),
    ("stale-rate", "market", "stale-price-settlement",
     "a settlement prices against the rate the target last stored, not the live one"),
    ("share-issuance", "state_machine", "zero-share-deposit",
     "a deposit mints no shares and keeps the assets"),
    ("vault-accounting", "fund_release", "share-price-mismatch",
     "a donation moves the share price the conversion reads"),
    ("erc4626", "fund_release", "donation-inflatable",
     "a donation inflates the share price a later depositor pays"),
    ("round-trip", "fund_release", "round-trip-gain",
     "a deposit/withdraw round trip returns more than it brought"),
    ("outflow", "fund_release", "unbacked-outflow",
     "the contract sends a token to a caller with no per-actor claim"),
    ("reserve", "fund_release", "reserve-mismatch",
     "a payout lowers the holding without lowering the reserve"),
    ("solvency", "fund_release", "unbacked-payout",
     "the contract pays a claim it does not hold the backing for"),
    ("conservation", "accounting", "accounting-mismatch",
     "value moves without an opposite move in the ledger"),
    ("supply", "accounting", "supply-ledger-desync",
     "the supply and the per-account ledger can diverge"),
    ("nonneg", "accounting", "underflow",
     "a subtraction underflows and a position absorbs the shortfall"),
    ("overflow", "accounting", "overflow",
     "an arithmetic aggregate wraps and a position absorbs the difference"),
    ("ordering", "state_machine", "ordering",
     "an operation that must follow another can be run before it"),
)


def _invariant_ids(target: Any) -> list[str]:
    try:
        return [str(getattr(spec, "inv_id", "") or "") for spec in target.invariants()]
    except Exception:  # noqa: BLE001 -- a model with no readable invariants has no leads
        return []


def derive_model_leads(target: Any) -> list[dict]:
    """Derive manipulation-family leads from a model's own invariants.

    Universal: it reads the model's invariant ids, so the same code produces
    leads for a Solidity, Vyper, Rust, Anchor, JS/TS or Python target. An
    invariant whose family is unknown produces no lead (never a guess).
    """
    leads: list[dict] = []
    seen: set[str] = set()
    for inv_id in _invariant_ids(target):
        if not inv_id:
            continue
        segments = inv_id.split(":")
        for prefix, family, primitive, mechanism in _FAMILIES:
            if any(seg == prefix or seg.startswith(prefix) for seg in segments):
                if inv_id in seen:
                    break
                seen.add(inv_id)
                leads.append({"primitive": primitive, "family": family,
                              "mechanism": mechanism, "invariant": inv_id,
                              "source": "model"})
                break
    return leads


__all__ = ["derive_model_leads"]
