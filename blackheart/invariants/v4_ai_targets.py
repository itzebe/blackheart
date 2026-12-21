"""Executable models for the Uniswap-v4 and AI-oracle classes.

* ``v4:balanced-at-unlock`` -- a singleton manager settles deltas lazily; if
  ``unlock`` releases the lock while a caller still owes, the caller has taken
  tokens it never paid for.
* ``v4:pool-isolated`` -- pool state keyed by the wrong dimension (the currency
  instead of the pool id) lets a swap in one pool debit another pool's backing.
* ``ai-oracle:answer-bounded`` -- a consumer accepts any answer from an off-chain
  model with no sanity band, so a fabricated price is used as a real one.

The AI answer is modelled as an *input* of a permissionless update: the off-chain
model, its prompt and its data are out of scope, and the honest limit is stated
in ``docs/TAXONOMY.md``. What is modelled is the consumer that trusts it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. v4 lock / unlock: every delta settled before release
# --------------------------------------------------------------------------- #

@dataclass
class ManagerState:
    manager: int = 0
    deltas: dict[str, int] = field(default_factory=dict)
    received: dict[str, int] = field(default_factory=dict)
    locked: bool = False


class V4UnlockImbalance(PureState, Target):
    """``unlock`` releases the lock even while a caller still owes the manager."""

    name = "v4-unlock-imbalance"
    ACTORS = ["attacker", "user"]

    def reset(self) -> ManagerState:
        return ManagerState(manager=1_000,
                            deltas={"attacker": 0, "user": 0},
                            received={"attacker": 0, "user": 0})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("lock", ["attacker", "user"], {}, weight=3),
            OpSpec("take", ["attacker", "user"], {"amount": [10, 100]}, weight=7,
                   description="take tokens from the singleton, owing them back"),
            OpSpec("settle", ["attacker", "user"], {"amount": [10, 100]}, weight=6),
            OpSpec("unlock", ["attacker", "user"], {}, weight=8),
        ]

    def _may_unlock(self, st: ManagerState) -> bool:
        """Vulnerable: no balance check -- the lock is always released."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "v4:balanced-at-unlock",
                "the lock is released only when every delta is settled: no caller "
                "owes the manager anything while the manager is unlocked",
                lambda st: st.locked or all(d == 0 for d in st.deltas.values()),
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: ManagerState, op: str, actor: str, params: dict[str, Any]) -> None:
        amount = int(params.get("amount", 0))
        if op == "lock":
            if not st.locked:
                st.locked = True
        elif op == "take":
            if not st.locked or st.manager < amount:
                return
            st.manager -= amount
            st.deltas[actor] = st.deltas.get(actor, 0) - amount
            st.received[actor] = st.received.get(actor, 0) + amount
        elif op == "settle":
            if not st.locked:
                return
            st.manager += amount
            st.deltas[actor] = min(0, st.deltas.get(actor, 0) + amount)
        elif op == "unlock":
            if not st.locked or not self._may_unlock(st):
                return
            st.locked = False

    def snapshot(self, st: ManagerState) -> dict[str, Any]:
        return {"manager": st.manager, "deltas": dict(st.deltas),
                "received": dict(st.received), "locked": st.locked}


class GuardedV4Unlock(PureState, Target):
    """The control: unlock refuses while any delta is outstanding."""

    name = "v4-unlock-imbalance-guarded"
    ACTORS = ["attacker", "user"]

    def reset(self) -> ManagerState:
        return ManagerState(manager=1_000,
                            deltas={"attacker": 0, "user": 0},
                            received={"attacker": 0, "user": 0})

    def ops(self) -> list[OpSpec]:
        return V4UnlockImbalance.ops(self)

    def _may_unlock(self, st: ManagerState) -> bool:
        return all(d == 0 for d in st.deltas.values())

    def invariants(self) -> list[InvariantSpec]:
        return V4UnlockImbalance.invariants(self)

    step = V4UnlockImbalance.step
    snapshot = V4UnlockImbalance.snapshot


# --------------------------------------------------------------------------- #
# 2. v4 pool isolation: a pool's reserve moves only by its own operations
# --------------------------------------------------------------------------- #

@dataclass
class PoolState:
    reserves: dict[str, int] = field(default_factory=dict)
    debits: dict[str, int] = field(default_factory=dict)
    received: dict[str, int] = field(default_factory=dict)


class V4PoolConfusion(PureState, Target):
    """Two pools share a currency key, so one pool's swap debits another's backing."""

    name = "v4-pool-confusion"
    ACTORS = ["attacker", "user"]

    def reset(self) -> PoolState:
        return PoolState(reserves={"A": 10_000, "B": 10_000}, debits={"A": 0, "B": 0},
                         received={"attacker": 0, "user": 0})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("swap", ["attacker", "user"], {"pool": ["A", "B"],
                                                  "amount": [10, 100]}, weight=8),
        ]

    def _reserve_key(self, pool: str) -> str:
        """Vulnerable: the singleton keys state by currency, not by pool id."""
        return "A"

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "v4:pool-isolated",
                "a pool's reserve changes only by operations on that pool: each "
                "reserve equals its own deposits minus its own debits",
                lambda st: all(st.reserves[p] == 10_000 - st.debits[p]
                               for p in ("A", "B")),
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: PoolState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "swap":
            return
        pool = str(params.get("pool", "A"))
        amount = int(params.get("amount", 0))
        key = self._reserve_key(pool)
        if st.reserves.get(key, 0) < amount:
            return
        st.reserves[key] -= amount
        st.debits[pool] = st.debits.get(pool, 0) + amount
        st.received[actor] = st.received.get(actor, 0) + amount

    def snapshot(self, st: PoolState) -> dict[str, Any]:
        return {"reserves": dict(st.reserves), "debits": dict(st.debits),
                "received": dict(st.received)}


class GuardedV4Pool(PureState, Target):
    """The control: state is keyed by the pool id."""

    name = "v4-pool-confusion-guarded"
    ACTORS = ["attacker", "user"]

    def reset(self) -> PoolState:
        return V4PoolConfusion.reset(self)

    def ops(self) -> list[OpSpec]:
        return V4PoolConfusion.ops(self)

    def _reserve_key(self, pool: str) -> str:
        return pool

    def invariants(self) -> list[InvariantSpec]:
        return V4PoolConfusion.invariants(self)

    step = V4PoolConfusion.step
    snapshot = V4PoolConfusion.snapshot


# --------------------------------------------------------------------------- #
# 3. AI oracle: an answer outside the sanity band is rejected
# --------------------------------------------------------------------------- #

@dataclass
class AiOracleState:
    price: int = 50
    sane_min: int = 10
    sane_max: int = 100


class AiOracleUnbounded(PureState, Target):
    """``poke`` stores whatever answer the off-chain model returned."""

    name = "ai-oracle-unbounded"
    ACTORS = ["attacker", "user"]

    def reset(self) -> AiOracleState:
        return AiOracleState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("poke", ["attacker", "user"], {"answer": [1, 1000]}, weight=8,
                   description="permissionless update from the AI price feed"),
        ]

    def _accepts(self, st: AiOracleState, answer: int) -> bool:
        """Vulnerable: no sanity band."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "ai-oracle:answer-bounded",
                "a price the consumer acts on stays inside the sanity band: an "
                "answer outside it is never adopted",
                lambda st: st.sane_min <= st.price <= st.sane_max,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: AiOracleState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "poke":
            return
        answer = int(params.get("answer", st.price))
        if not self._accepts(st, answer):
            return
        st.price = answer

    def snapshot(self, st: AiOracleState) -> dict[str, Any]:
        return {"price": st.price, "sane_min": st.sane_min, "sane_max": st.sane_max}


class GuardedAiOracle(PureState, Target):
    """The control: an answer outside the band is refused."""

    name = "ai-oracle-unbounded-guarded"
    ACTORS = ["attacker", "user"]

    def reset(self) -> AiOracleState:
        return AiOracleUnbounded.reset(self)

    def ops(self) -> list[OpSpec]:
        return AiOracleUnbounded.ops(self)

    def _accepts(self, st: AiOracleState, answer: int) -> bool:
        return st.sane_min <= answer <= st.sane_max

    def invariants(self) -> list[InvariantSpec]:
        return AiOracleUnbounded.invariants(self)

    step = AiOracleUnbounded.step
    snapshot = AiOracleUnbounded.snapshot
