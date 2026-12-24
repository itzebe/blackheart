"""Executable target for the multicall ``msg.value`` reuse class.

A router exposes ``multicall(bytes[] calls)`` that ``delegatecall``s each entry in
the caller's context. ``msg.value`` is a property of the outer frame, so **every**
sub-call sees the full amount: a caller who sends 100 once and passes three
``deposit()`` entries is credited 300.

The vulnerable and guarded variants differ in one method, :meth:`MulticallRouter._credit_for`:
the vulnerable one credits ``value * calls``, the guarded one credits ``value``
once (the router tracks what it has already accounted for). One invariant makes
the defect explicit:

  * ``credited-never-exceeds-msgvalue`` -- the router never credits more than the
    value it actually received.

This is an engine fixture; no I/O, no network, no real funds.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


@dataclass
class MulticallState:
    received: int = 0                                     # msg.value actually paid in
    credited: dict[str, int] = field(default_factory=dict)  # value credited per actor
    wallet: dict[str, int] = field(default_factory=dict)


class MulticallRouter(PureState, Target):
    """A router whose ``multicall`` lets every sub-call see the same ``msg.value``."""

    name = "multicall-msgvalue-reuse"
    ACTORS = ["attacker"]

    def reset(self) -> MulticallState:
        st = MulticallState()
        st.wallet = {"attacker": 1_000}
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("multicall", ["attacker"], {"calls": [1, 2, 3], "value": [100]},
                   weight=6,
                   description="multicall([deposit, deposit, ...]) with a single msg.value"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _credit_for(self, value: int, calls: int) -> int:
        """Vulnerable: every sub-call sees the full msg.value."""
        return value * calls

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "credited-never-exceeds-msgvalue",
                "the router never credits more value than the msg.value it received",
                lambda st: sum(st.credited.values()) <= st.received,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: MulticallState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "multicall":
            return
        calls = int(params["calls"])
        value = int(params["value"])
        if st.wallet.get(actor, 0) < value:
            return
        st.wallet[actor] -= value
        st.received += value
        st.credited[actor] = st.credited.get(actor, 0) + self._credit_for(value, calls)

    def snapshot(self, st: MulticallState) -> dict[str, Any]:
        return {
            "received": st.received,
            "credited": dict(st.credited),
            "wallet": dict(st.wallet),
        }


class GuardedMulticallRouter(MulticallRouter):
    """The control: the router accounts for the value once."""

    name = "multicall-msgvalue-reuse-guarded"

    def _credit_for(self, value: int, calls: int) -> int:
        """Guarded: the value is credited once, however many sub-calls run."""
        return value
