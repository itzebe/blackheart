"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``cross-function-reentrancy`` -- a withdrawal makes an external call before
    updating state; during the callback the attacker re-enters a *different*
    function (``transfer``) that moves the still-unburned shares, then the
    withdrawal also pays out. A global lock (or checks-effects-interactions) is
    the fix. Distinct from ``callback-reentrancy`` (same function re-entered) and
    ``readonly-reentrancy`` (a view read mid-callback).
  * ``reward-double-claim`` -- a claim pays the accrued reward but never zeroes
    it, so a second claim pays the same reward again. Distinct from
    ``reward-manipulation`` (a missing stake-time checkpoint).
  * ``cross-chain-signature-replay`` -- a signature is deduplicated per chain but
    its domain omits ``chainId``, so the same signature is valid on a second
    chain and spends the authorization twice. Distinct from ``permit-replay``
    (same chain, no nonce) and ``signature-malleability`` (same chain, mutated
    encoding).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Cross-function reentrancy -- callback re-enters a different function
# --------------------------------------------------------------------------- #

@dataclass
class CrossFunctionState:
    shares: dict[str, int] = field(default_factory=dict)
    paid_out: int = 0
    mid_callback: bool = False
    pending: int = 0
    initial_shares: int = 100


class CrossFunctionReentrancyVault(PureState, Target):
    """A vault whose withdrawal calls out before burning shares, with no global lock."""

    name = "cross-function-reentrancy"
    ACTORS = ["attacker"]

    def reset(self) -> CrossFunctionState:
        st = CrossFunctionState()
        st.shares = {"attacker": 100, "alt": 0}
        st.paid_out = 0
        st.mid_callback = False
        st.pending = 0
        st.initial_shares = 100
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("withdraw", self.ACTORS, {}, weight=5,
                   description="start a withdrawal (external call before state update)"),
            OpSpec("transfer", self.ACTORS, {}, weight=5,
                   description="move shares -- a different function, re-entered mid-callback"),
            OpSpec("settle", self.ACTORS, {}, weight=3,
                   description="finish the withdrawal"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _can_transfer(self, st: CrossFunctionState) -> bool:
        """Vulnerable: no cross-function lock, so a sibling function runs mid-callback."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "shares-conserved",
                "payout plus outstanding shares never exceeds what was deposited",
                lambda st: st.paid_out + sum(st.shares.values()) <= st.initial_shares,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: CrossFunctionState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "withdraw":
            if st.mid_callback:
                return
            st.pending = st.shares.get("attacker", 0)
            st.mid_callback = True
        elif op == "transfer":
            if not self._can_transfer(st):
                return
            amount = st.shares.get("attacker", 0)
            if amount <= 0:
                return
            st.shares["attacker"] = 0
            st.shares["alt"] = st.shares.get("alt", 0) + amount
        elif op == "settle":
            if not st.mid_callback:
                return
            burn = min(st.pending, st.shares.get("attacker", 0))
            st.shares["attacker"] = st.shares.get("attacker", 0) - burn
            st.paid_out += st.pending
            st.pending = 0
            st.mid_callback = False

    def snapshot(self, st: CrossFunctionState) -> dict[str, Any]:
        return {
            "shares": dict(st.shares),
            "paid_out": st.paid_out,
            "mid_callback": st.mid_callback,
            "pending": st.pending,
            "initial_shares": st.initial_shares,
        }


class GuardedCrossFunctionReentrancyVault(CrossFunctionReentrancyVault):
    """Same vault, but a global lock blocks every sibling function during the callback."""

    name = "cross-function-reentrancy-guarded"

    def _can_transfer(self, st: CrossFunctionState) -> bool:
        return not st.mid_callback


# --------------------------------------------------------------------------- #
# 2. Reward double-claim -- a claim that never zeroes the accrued amount
# --------------------------------------------------------------------------- #

@dataclass
class RewardClaimState:
    accrued: int = 100
    claimed: int = 0
    pool: int = 1000
    initial_accrued: int = 100


class RewardDoubleClaim(PureState, Target):
    """A staking reward pool whose claim pays the accrued amount but never resets it."""

    name = "reward-double-claim"
    ACTORS = ["attacker"]

    def reset(self) -> RewardClaimState:
        return RewardClaimState(accrued=100, claimed=0, pool=1000, initial_accrued=100)

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("claim", self.ACTORS, {}, weight=5,
                   description="claim accrued rewards"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _pay(self, st: RewardClaimState) -> None:
        """Vulnerable: pays the accrued amount but leaves it in place for a second claim."""
        payout = min(st.accrued, st.pool)
        st.pool -= payout
        st.claimed += payout

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "reward-paid-once",
                "accrued rewards are paid at most once",
                lambda st: st.claimed <= st.initial_accrued,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: RewardClaimState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "claim":
            self._pay(st)

    def snapshot(self, st: RewardClaimState) -> dict[str, Any]:
        return {
            "accrued": st.accrued,
            "claimed": st.claimed,
            "pool": st.pool,
            "initial_accrued": st.initial_accrued,
        }


class GuardedRewardDoubleClaim(RewardDoubleClaim):
    """Same pool, but the accrued amount is zeroed once it has been paid."""

    name = "reward-double-claim-guarded"

    def _pay(self, st: RewardClaimState) -> None:
        payout = min(st.accrued, st.pool)
        st.accrued = 0
        st.pool -= payout
        st.claimed += payout


# --------------------------------------------------------------------------- #
# 3. Cross-chain signature replay -- a signature with no chainId binding
# --------------------------------------------------------------------------- #

@dataclass
class CrossChainSigState:
    allowance: int = 100
    owner_balance: int = 1000
    spent: int = 0
    used_a: bool = False
    used_b: bool = False
    nonce_used: bool = False


class CrossChainSignatureReplay(PureState, Target):
    """A signature deduplicated per chain, but valid on every chain."""

    name = "cross-chain-signature-replay"
    ACTORS = ["attacker"]

    def reset(self) -> CrossChainSigState:
        return CrossChainSigState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("submit", self.ACTORS, {"chain": ["a", "b"]}, weight=5,
                   description="submit a signature that is valid on every chain"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _already_used(self, st: CrossChainSigState, chain: str) -> bool:
        """Vulnerable: dedupe is per chain, so each chain sees its own 'first' use."""
        return st.used_a if chain == "a" else st.used_b

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "signature-used-once",
                "one signature spends at most once across all chains",
                lambda st: st.spent <= st.allowance,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: CrossChainSigState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "submit":
            return
        chain = str(params["chain"])
        if self._already_used(st, chain):
            return
        if chain == "a":
            st.used_a = True
        else:
            st.used_b = True
        st.nonce_used = True
        amount = min(st.allowance, st.owner_balance)
        if amount <= 0:
            return
        st.owner_balance -= amount
        st.spent += amount

    def snapshot(self, st: CrossChainSigState) -> dict[str, Any]:
        return {
            "allowance": st.allowance,
            "owner_balance": st.owner_balance,
            "spent": st.spent,
            "used_a": st.used_a,
            "used_b": st.used_b,
            "nonce_used": st.nonce_used,
        }


class GuardedCrossChainSignatureReplay(CrossChainSignatureReplay):
    """Same signature, but the domain binds the chain, so the nonce is global."""

    name = "cross-chain-signature-replay-guarded"

    def _already_used(self, st: CrossChainSigState, chain: str) -> bool:
        return st.nonce_used
