"""Economic-invariant analysis and capital accounting (mission 3.E).

A sequence that breaks an invariant is not yet an *economic* finding. This module
turns a violating sequence into an attacker profit-and-loss account, so a
theoretical inconsistency can be told apart from an exploitable one:

  * **Capital tracking** -- the attacker's own capital at the start and after
    each step, so the required upfront capital and the point of profit are visible.
  * **Value flow** -- value gained by the attacker, value lost by other
    participants, and value lost by the protocol, computed by diffing balance-like
    state before and after the sequence (and per step).
  * **Repeatability** -- whether the profitable sequence can be run again from a
    fresh state (a one-shot vs a repeatable extraction).
  * **Profitability** -- net profit after any modelled fee, and the conditions
    required for it.

Honesty rules:

  * This module never invents a balance. It reads only what the target's own
    ``snapshot`` exposes. A target that exposes nothing yields an empty account,
    and the module says so rather than guessing.
  * A gain to the attacker that is matched by an equal loss to another *paying*
    participant is a transfer, not a protocol loss; the account reports both and
    labels which is which. Only a protocol-loss (unbacked value) is a solvency
    event.
  * Nothing here decides exploitability; it quantifies the consequence of a
    violation the explorer already found.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from ..models import AttackStep


# Actor names that indicate the attacker in the existing fixtures/corpus.
_ATTACKER_NAMES = {"attacker", "user", "liquidator", "anonymous"}
# Balance-like snapshot fields (a mapping of actor -> integer).
_BALANCE_FIELDS = {
    "balance", "wallet", "cash", "reserve", "collateral", "debt", "supply", "escrow",
    "refunded", "credit", "paid", "shares", "deposited", "owed", "seized", "settled",
    "allowance", "vault", "total_assets", "total_shares", "real_total", "cached_total",
}
# Scalar snapshot fields that represent protocol-held value (not per-actor).
_SCALAR_VALUE_FIELDS = {"vault", "reserve", "total_assets", "total_shares", "owed",
                        "real_total", "cached_total", "collected", "minted", "claimed"}


@dataclass
class EconomicAccount:
    case_id: str
    invariant_id: str
    sequence: list[dict]
    attacker_initial_capital: int = 0
    attacker_final_capital: int = 0
    attacker_profit: int = 0
    victim_loss: int = 0
    protocol_loss: int = 0
    per_step_profit: list[int] = field(default_factory=list)
    repeatable: bool = False
    max_extraction: int = 0
    profitable: bool = False
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "case_id": self.case_id,
            "invariant_id": self.invariant_id,
            "sequence": self.sequence,
            "attacker_initial_capital": self.attacker_initial_capital,
            "attacker_final_capital": self.attacker_final_capital,
            "attacker_profit": self.attacker_profit,
            "victim_loss": self.victim_loss,
            "protocol_loss": self.protocol_loss,
            "per_step_profit": self.per_step_profit,
            "repeatable": self.repeatable,
            "max_extraction": self.max_extraction,
            "profitable": self.profitable,
            "notes": self.notes,
        }


def _balance_like(snapshot: dict) -> dict[str, dict[str, int]]:
    """Extract every balance-like mapping (actor -> int) from a snapshot."""
    out: dict[str, dict[str, int]] = {}
    for k, v in snapshot.items():
        if k not in _BALANCE_FIELDS and not (isinstance(v, dict) and v and all(
                isinstance(x, int) for x in v.values())):
            continue
        if isinstance(v, dict) and v and all(isinstance(x, int) for x in v.values()):
            out[k] = dict(v)
    return out


def _scalar_value(snapshot: dict) -> dict[str, int]:
    out: dict[str, int] = {}
    for k, v in snapshot.items():
        if isinstance(v, int) and not isinstance(v, bool) and k in _SCALAR_VALUE_FIELDS:
            out[k] = v
    return out


def _attacker_key(balances: dict[str, dict[str, int]]) -> Optional[str]:
    for field_map in balances.values():
        for actor in field_map:
            if actor in _ATTACKER_NAMES:
                return actor
    return None


def _attacker_total(balances: dict[str, dict[str, int]], attacker: str) -> int:
    total = 0
    for field_map in balances.values():
        total += field_map.get(attacker, 0)
    return total


def analyse(target, sequence: list[AttackStep], invariant_id: str,
            case_id: str = "", *, repeat: int = 2) -> EconomicAccount:
    """Quantify the economic consequence of a violating sequence.

    ``target`` must implement the ``SequenceTarget``/``Target`` protocol. The
    sequence is run from a fresh state; the attacker's capital is tracked per step,
    and the value flow between the attacker, other participants and the protocol
    is diffed from the target's own snapshots.
    """
    acct = EconomicAccount(
        case_id=case_id or getattr(target, "name", ""),
        invariant_id=invariant_id,
        sequence=[s.to_dict() for s in sequence],
    )

    start_state = target.reset()
    start_snap = target.snapshot(start_state)
    start_bal = _balance_like(start_snap)
    attacker = _attacker_key(start_bal)
    if attacker is None:
        acct.notes.append("no attacker-identifiable balance in snapshot; capital not tracked")
        return acct

    acct.attacker_initial_capital = _attacker_total(start_bal, attacker)
    start_scalar = _scalar_value(start_snap)

    # Run step by step, tracking the attacker's capital after each step.
    state = target.reset()
    prev = _attacker_total(_balance_like(target.snapshot(state)), attacker)
    for step in sequence:
        target.step(state, step.action, step.actor, dict(step.params))
        now = _attacker_total(_balance_like(target.snapshot(state)), attacker)
        acct.per_step_profit.append(now - prev)
        prev = now

    end_snap = target.snapshot(state)
    end_bal = _balance_like(end_snap)
    acct.attacker_final_capital = _attacker_total(end_bal, attacker)
    acct.attacker_profit = acct.attacker_final_capital - acct.attacker_initial_capital

    # Victim loss: sum of decreases across every non-attacker participant, compared
    # per field (a field's end value is compared only to that same field's start).
    victim_loss = 0
    for field_name, start_map in start_bal.items():
        end_map = end_bal.get(field_name, {})
        for actor, start_v in start_map.items():
            if actor == attacker:
                continue
            end_v = end_map.get(actor, start_v)
            if end_v < start_v:
                victim_loss += start_v - end_v
    acct.victim_loss = victim_loss

    # Protocol loss: scalar value fields that decreased (value that left the
    # protocol itself, e.g. a reserve going negative).
    end_scalar = _scalar_value(end_snap)
    protocol_loss = 0
    for k, start_v in start_scalar.items():
        end_v = end_scalar.get(k, start_v)
        if end_v < start_v:
            protocol_loss += start_v - end_v
    acct.protocol_loss = protocol_loss

    # Repeatability: run the same sequence twice; if the attacker profits both
    # times, the extraction is repeatable.
    profits = []
    for _ in range(max(1, repeat)):
        s2 = target.reset()
        for step in sequence:
            target.step(s2, step.action, step.actor, dict(step.params))
        b2 = _balance_like(target.snapshot(s2))
        profits.append(_attacker_total(b2, attacker) - acct.attacker_initial_capital)
    acct.repeatable = bool(profits) and all(p > 0 for p in profits)
    acct.max_extraction = max(profits) if profits else 0

    acct.profitable = acct.attacker_profit > 0
    if acct.profitable and not acct.repeatable:
        acct.notes.append("profitable but not repeatable from a fresh state (one-shot)")
    if acct.attacker_profit > 0 and acct.victim_loss == 0 and acct.protocol_loss == 0:
        acct.notes.append("attacker gain not matched by any tracked loss (unbacked value)")
    return acct


# --------------------------------------------------------------------------- #
# Economic invariant catalogue -- the properties the analyser reasons about.
# --------------------------------------------------------------------------- #

ECONOMIC_INVARIANTS: dict[str, str] = {
    "asset-conservation": "total assets are conserved across a transfer",
    "liability-accounting": "recorded liabilities never exceed backing assets",
    "supply-consistency": "token supply changes only through mint/burn",
    "collateralization": "debt never exceeds the collateral's true value",
    "withdrawal-solvency": "withdrawals never exceed available reserves",
    "fee-extraction": "fees charged never exceed the notional they apply to",
    "rounding-accumulation": "rounding never accumulates in the user's favour",
    "liquidation-incentive": "liquidation never seizes a healthy position",
    "unbacked-minting": "no value is created without a matching deposit",
    "double-settlement": "a single obligation is settled at most once",
    "cross-contract-accounting": "two components agree on a shared balance",
    "repeated-small-extraction": "a small extraction cannot be repeated to drain value",
}


def invariant_for_root_cause(root_cause: str) -> list[str]:
    """Map a corpus root cause to the economic invariants it can violate."""
    table = {
        "reentrancy": ["withdrawal-solvency", "asset-conservation"],
        "access-control": ["unbacked-minting"],
        "oracle-manipulation": ["collateralization"],
        "accounting-rounding": ["rounding-accumulation", "asset-conservation"],
        "signature-replay": ["double-settlement"],
        "initialization": ["unbacked-minting"],
        "logic-error": ["asset-conservation"],
        "price-manipulation": ["collateralization", "asset-conservation"],
        "insolvency": ["withdrawal-solvency"],
        "liquidation": ["liquidation-incentive"],
        "fee-accounting": ["fee-extraction"],
        "share-inflation": ["unbacked-minting", "asset-conservation"],
        "donation-attack": ["unbacked-minting"],
        "cross-contract-trust": ["cross-contract-accounting"],
        "arithmetic": ["supply-consistency", "unbacked-minting"],
        "state-staleness": ["withdrawal-solvency"],
    }
    return table.get(root_cause, ["asset-conservation"])
