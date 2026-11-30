"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``facet-storage-collision`` -- two facets (a settings facet and a vault facet)
    declare their variables at the same storage slot, so writing the setting
    corrupts the balance and the vault pays out the corrupted value. Distinct
    from ``storage-collision`` (implementation logic overwriting the proxy's
    reserved admin slot): this is a *facet-to-facet* collision.
  * ``tx-origin-auth`` -- a privileged function authorises on ``tx.origin``, so a
    phishing contract the owner is tricked into calling passes the check and
    drains the owner. Distinct from ``access-control`` (an *ungated* write): the
    gate exists, it just checks the wrong subject.
  * ``governance-double-execution`` -- a passed proposal has no executed flag, so
    it is executed repeatedly and pays its grant each time. Distinct from
    ``flashloan-governance`` (voting-power snapshot): this is *idempotency*.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Facet storage collision -- two facets write/read the same slot
# --------------------------------------------------------------------------- #

@dataclass
class FacetStorageState:
    slots: dict[int, int] = field(default_factory=dict)
    withdrawn: int = 0
    initial_balance: int = 100


class FacetStorageCollision(PureState, Target):
    """A settings facet and a vault facet that both use storage slot 1."""

    name = "facet-storage-collision"
    ACTORS = ["attacker"]
    BALANCE_SLOT = 1

    def reset(self) -> FacetStorageState:
        st = FacetStorageState()
        st.slots = {1: 100, 5: 0}
        st.withdrawn = 0
        st.initial_balance = 100
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("set_fee", self.ACTORS, {"value": [50, 10000]}, weight=5,
                   description="the settings facet writes its fee slot"),
            OpSpec("withdraw", self.ACTORS, {}, weight=5,
                   description="the vault facet reads its balance slot"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _fee_slot(self, st: FacetStorageState) -> int:
        """Vulnerable: the settings facet reuses the vault's balance slot."""
        return self.BALANCE_SLOT

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "withdrawals-capped-at-balance",
                "withdrawals never exceed the deposited balance",
                lambda st: st.withdrawn <= st.initial_balance,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: FacetStorageState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "set_fee":
            st.slots[self._fee_slot(st)] = int(params["value"])
        elif op == "withdraw":
            amount = st.slots.get(self.BALANCE_SLOT, 0)
            st.slots[self.BALANCE_SLOT] = 0
            st.withdrawn += amount

    def snapshot(self, st: FacetStorageState) -> dict[str, Any]:
        return {
            "slots": dict(st.slots),
            "withdrawn": st.withdrawn,
            "initial_balance": st.initial_balance,
        }


class GuardedFacetStorageCollision(FacetStorageCollision):
    """Same facets, but the settings facet uses its own dedicated slot."""

    name = "facet-storage-collision-guarded"

    def _fee_slot(self, st: FacetStorageState) -> int:
        return 5


# --------------------------------------------------------------------------- #
# 2. tx.origin auth -- a phishing contract passes the owner check
# --------------------------------------------------------------------------- #

@dataclass
class TxOriginState:
    owner_balance: int = 1000
    attacker_balance: int = 0
    tx_origin: str = "owner"          # the phished owner initiated the outer tx
    msg_sender: str = "attacker_contract"


class TxOriginAuth(PureState, Target):
    """A privileged function that authorises on ``tx.origin`` instead of ``msg.sender``."""

    name = "tx-origin-auth"
    ACTORS = ["attacker"]

    def reset(self) -> TxOriginState:
        return TxOriginState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("drain", self.ACTORS, {}, weight=5,
                   description="the attacker contract calls a tx.origin-gated function"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _authorized(self, st: TxOriginState) -> bool:
        """Vulnerable: checks tx.origin, which the phishing contract inherits from the owner."""
        return st.tx_origin == "owner"

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "attacker-cannot-drain-owner",
                "a phishing contract never extracts the owner's funds",
                lambda st: st.attacker_balance == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: TxOriginState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "drain" or not self._authorized(st):
            return
        amount = st.owner_balance
        st.owner_balance = 0
        st.attacker_balance += amount

    def snapshot(self, st: TxOriginState) -> dict[str, Any]:
        return {
            "owner_balance": st.owner_balance,
            "attacker_balance": st.attacker_balance,
            "tx_origin": st.tx_origin,
            "msg_sender": st.msg_sender,
        }


class GuardedTxOriginAuth(TxOriginAuth):
    """Same function, but it authorises on the immediate caller (msg.sender)."""

    name = "tx-origin-auth-guarded"

    def _authorized(self, st: TxOriginState) -> bool:
        return st.msg_sender == "owner"


# --------------------------------------------------------------------------- #
# 3. Governance double execution -- a passed proposal with no executed flag
# --------------------------------------------------------------------------- #

@dataclass
class GovExecState:
    treasury: int = 1000
    executions: int = 0
    paid: int = 0
    executed: bool = False


class GovernanceDoubleExecution(PureState, Target):
    """A governance executor that never marks a proposal as executed."""

    name = "governance-double-execution"
    ACTORS = ["attacker"]
    GRANT = 100

    def reset(self) -> GovExecState:
        return GovExecState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("execute", self.ACTORS, {}, weight=5,
                   description="execute a passed proposal"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _mark_executed(self, st: GovExecState) -> None:
        """Vulnerable: the proposal is never marked executed, so it can run again."""
        return None

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "proposal-executes-once",
                "a passed proposal is executed at most once",
                lambda st: st.executions <= 1,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: GovExecState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "execute" or st.executed:
            return
        if st.treasury < self.GRANT:
            return
        st.treasury -= self.GRANT
        st.paid += self.GRANT
        st.executions += 1
        self._mark_executed(st)

    def snapshot(self, st: GovExecState) -> dict[str, Any]:
        return {
            "treasury": st.treasury,
            "executions": st.executions,
            "paid": st.paid,
            "executed": st.executed,
        }


class GuardedGovernanceDoubleExecution(GovernanceDoubleExecution):
    """Same executor, but a proposal is marked executed on its first run."""

    name = "governance-double-execution-guarded"

    def _mark_executed(self, st: GovExecState) -> None:
        st.executed = True
