"""Executable target for the permit front-run griefing class.

A protocol offers a single transaction that both authorises (``permit``) and acts
(``permitAndDeposit``). A permit is a signature over a nonce, and the nonce is
consumed the moment the permit is *submitted* -- by anyone, because the signature
is public in the mempool. A front-runner can submit the victim's permit first,
consume the nonce, and the victim's own transaction then reverts at the permit
step: the deposit never happens and the victim must sign again.

The vulnerable and guarded variants differ in one method,
:meth:`PermitFlow._frontrun_dooms`:
the vulnerable one lets a consumed nonce revert the whole transaction, the guarded
one tolerates an already-used nonce and still performs the action. One invariant:

  * ``victim-transaction-not-griefed`` -- a third party cannot make another
    user's permit-and-act transaction fail.

This is an engine fixture; no I/O, no network, no real funds.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


@dataclass
class PermitState:
    nonce_used: bool = False
    blocked: bool = False                                  # the victim's tx was doomed
    deposited: int = 0
    wallet: dict[str, int] = field(default_factory=dict)


class PermitFlow(PureState, Target):
    """A permit-and-act transaction that a front-runner can make revert."""

    name = "permit-griefing"
    ACTORS = ["attacker", "victim"]

    def reset(self) -> PermitState:
        st = PermitState()
        st.wallet = {"attacker": 0, "victim": 1_000}
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("frontrunPermit", ["attacker"], {}, weight=5,
                   description="submit the victim's permit first, consuming its nonce"),
            OpSpec("permitAndDeposit", ["victim"], {"amount": [100]}, weight=5,
                   description="the victim's single transaction: permit then deposit"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _frontrun_dooms(self) -> bool:
        """Vulnerable: a consumed nonce reverts the victim's whole transaction."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "victim-transaction-not-griefed",
                "a third party cannot consume the victim's permit nonce and leave "
                "the victim's transaction failing",
                lambda st: not st.blocked,
                severity_if_broken="medium",
            ),
        ]

    def step(self, st: PermitState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "frontrunPermit":
            st.nonce_used = True
            if self._frontrun_dooms():
                st.blocked = True
        elif op == "permitAndDeposit":
            amount = int(params["amount"])
            if st.wallet.get(actor, 0) < amount:
                return
            if st.nonce_used and self._frontrun_dooms():
                return                                  # the whole transaction reverts
            st.nonce_used = True
            st.wallet[actor] -= amount
            st.deposited += amount

    def snapshot(self, st: PermitState) -> dict[str, Any]:
        return {
            "nonce_used": st.nonce_used,
            "blocked": st.blocked,
            "deposited": st.deposited,
            "wallet": dict(st.wallet),
        }


class GuardedPermitFlow(PermitFlow):
    """The control: an already-used nonce does not stop the action."""

    name = "permit-griefing-guarded"

    def _frontrun_dooms(self) -> bool:
        """Guarded: the action tolerates a consumed nonce (try/catch or a check)."""
        return False
