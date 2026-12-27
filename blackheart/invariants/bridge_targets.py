"""Executable target for the bridge fill-replay class.

A bridge spoke records a deposit as a **relay** (a hash with an amount) and pays
that amount out when a relayer fills it. If the fill path pays the recorded amount
**without marking the relay filled**, the same relay can be filled again: the
second payout is backed by no deposit of its own, so it comes out of the reserve
that other users' relays rely on and their fills stop being payable.

The vulnerable and guarded variants differ in exactly one method,
:meth:`BridgeSpoke._may_fill`: the vulnerable one allows a relay to be filled
any number of times, the guarded one allows it once. Two invariants make the
defect explicit:

  * ``relay-paid-at-most-once`` -- no relay is ever paid twice (the double fill).
  * ``reserve-covers-unfilled-claims`` -- the spoke still holds enough to pay
    every relay that has not been filled, so a legitimate claimant is never
    left unpaid (the impact).

The unprivileged case is the one modelled here: the filler is any caller, so the
double payment is an ordinary attacker's gain rather than a trusted-role action.
This is an engine fixture -- no I/O, no network, no real funds.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


@dataclass
class SpokeState:
    reserve: int = 0                                    # backing the spoke holds
    relays: dict[int, int] = field(default_factory=dict)   # relay id -> recorded amount
    fills: dict[int, int] = field(default_factory=dict)    # relay id -> times paid
    wallet: dict[str, int] = field(default_factory=dict)   # external balances
    paid_total: int = 0                                 # total paid out by fills


class BridgeSpoke(PureState, Target):
    """A spoke whose fill path pays a relay without recording that it was filled."""

    name = "bridge-fill-replay"
    ACTORS = ["attacker", "user"]

    def reset(self) -> SpokeState:
        st = SpokeState()
        st.reserve = 0
        st.wallet = {"attacker": 0, "user": 3_000}
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", ["user"], {"relay": [1, 2, 3], "amount": [100, 500, 1000]},
                   weight=3, description="a user deposits; the relay is recorded and backed"),
            OpSpec("fill", ["attacker"], {"relay": [1, 2, 3]}, weight=6,
                   description="fill a relay: pay its recorded amount out of the reserve"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_fill(self, st: SpokeState, relay: int) -> bool:
        """Vulnerable: a relay may be paid any number of times."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "relay-paid-at-most-once",
                "no relay is filled twice, so no deposit is paid out twice",
                lambda st: all(times <= 1 for times in st.fills.values()),
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "reserve-covers-unfilled-claims",
                "the spoke still holds enough to pay every relay not yet filled, "
                "so a legitimate claimant is never left unpaid",
                lambda st: st.reserve >= sum(
                    amount for relay, amount in st.relays.items()
                    if st.fills.get(relay, 0) == 0),
                severity_if_broken="high",
            ),
        ]

    def step(self, st: SpokeState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "deposit":
            relay = int(params["relay"])
            amount = int(params["amount"])
            if st.wallet.get(actor, 0) < amount:
                return
            st.wallet[actor] -= amount
            st.relays[relay] = amount
            st.reserve += amount
        elif op == "fill":
            relay = int(params["relay"])
            amount = st.relays.get(relay, 0)
            if amount <= 0 or st.reserve < amount:
                return
            if not self._may_fill(st, relay):
                return
            st.reserve -= amount
            st.wallet[actor] = st.wallet.get(actor, 0) + amount
            st.paid_total += amount
            st.fills[relay] = st.fills.get(relay, 0) + 1

    def snapshot(self, st: SpokeState) -> dict[str, Any]:
        return {
            "reserve": st.reserve,
            "paid_total": st.paid_total,
            "relays": dict(st.relays),
            "fills": dict(st.fills),
            "wallet": dict(st.wallet),
        }


class GuardedBridgeSpoke(BridgeSpoke):
    """The control: a relay is filled at most once."""

    name = "bridge-fill-replay-guarded"

    def _may_fill(self, st: SpokeState, relay: int) -> bool:
        """Guarded: refuse a relay that has already been paid."""
        return st.fills.get(relay, 0) == 0
