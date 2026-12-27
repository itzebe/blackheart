"""Executable models for two incident classes the engine must *break*, not describe.

Both are recent, real, and shaped the same way: a value path settles against a
number the protocol saved, while the number that decides the truth has moved.

  * ``stake-rate-gap`` -- the hyUSD / Hylo pattern. A stake pool's exchange rate
    is movable (a large deposit, a donation, a flash loan unwound in the same
    block), but the protocol credits a share claim at the rate it last *stored*.
    Move the live rate, buy the claim at the stale price, redeem it at the live
    one, and the difference is paid by every other holder. The incident burned
    ~9.86M hyUSD from the Earn Pool across eleven flash loans in twelve seconds
    after the stake-pool rate opened a 13% gap between the live and stored
    hyloSOL price.

  * ``native-yield-mint`` -- the ApeChain pattern. A chain's native-yield module
    mints its token for accrued yield without proving that any asset backs the
    new supply, and the bridge credits the destination for tokens that were never
    locked or burned on the source. The incident created APE that never existed
    and bridged 138,000,000 of it to Ethereum.

Each ships a **vulnerable** variant (the modelled attack succeeds with an
attacker-reachable violation) and a **guarded** variant that restores the single
missing control (settle at the live rate; require backing before minting). The
two differ in one method, so the contrast isolates the defect.

These are engine fixtures: deterministic, no I/O, no network, no real funds. A
model proves the engine can break the *class*; it is not a claim that a given
deployment is vulnerable. See :mod:`blackheart.invariants.coverage` and
``docs/INCIDENTS.md``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target

#: A rate is parts per thousand of the base asset, so 1000 == 1.000.
SCALE = 1000

#: The largest live-vs-stored deviation a correct settlement tolerates (5%).
DEVIATION_TOLERANCE = 50


# --------------------------------------------------------------------------- #
# 1. Stake-rate gap -- a claim credited at the stored rate, redeemed at the live
# --------------------------------------------------------------------------- #

@dataclass
class StakeRateState:
    pool_base: int = 1000
    pool_lp: int = 1000
    stored_rate: int = SCALE
    earn_base: int = 0
    pool_lst: int = 0
    shares: dict[str, int] = field(default_factory=dict)
    wallet: dict[str, int] = field(default_factory=dict)
    flash_debt: int = 0
    stale_credits: int = 0
    last_credit: int = 0
    price_high: int = 0
    price_drops: int = 0

    @property
    def live_rate(self) -> int:
        """The rate the stake pool's own balances imply right now."""
        return self.pool_base * SCALE // max(1, self.pool_lp)

    @property
    def earn_value(self) -> int:
        """The Earn Pool's assets, marked at the live rate."""
        return self.earn_base + self.pool_lst * self.live_rate // SCALE

    @property
    def total_shares(self) -> int:
        return sum(self.shares.values())

    @property
    def pool_price(self) -> int:
        total = self.total_shares
        return self.earn_value * SCALE // total if total else SCALE


class StakeRateGap(PureState, Target):
    """An Earn Pool that credits a share claim at the rate it last *stored*.

    The stake pool's live rate is ``pool_base / pool_lp``; anyone can move it by
    donating base (no LP is minted) and a flash loan makes the move free. The
    Earn Pool holds the liquid-staking token, so its own share price follows the
    live rate. A correct pool credits a deposit at that live price. The
    vulnerable pool credits at ``stored_rate``, so a depositor who moves the live
    rate first buys shares at the old price and redeems them at the new one; the
    difference is paid by the holders who were already in the pool.
    """

    name = "stake-rate-gap"
    ACTORS = ["attacker", "victim"]
    INITIAL_WALLET = 20_000
    INITIAL_VICTIM_SHARES = 100_000
    INITIAL_POOL_LST = 100_000

    def reset(self) -> StakeRateState:
        st = StakeRateState()
        st.pool_base, st.pool_lp = 1000, 1000
        st.stored_rate = SCALE
        st.earn_base = 0
        st.pool_lst = self.INITIAL_POOL_LST
        st.wallet = {"attacker": self.INITIAL_WALLET, "victim": 100_000}
        st.shares = {"attacker": 0, "victim": self.INITIAL_VICTIM_SHARES}
        st.flash_debt = 0
        st.stale_credits = 0
        st.last_credit = 0
        st.price_high = st.pool_price
        st.price_drops = 0
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("flashBorrow", ["attacker"], {"amount": [100, 500, 1000]},
                   weight=2, description="borrow base for one transaction"),
            OpSpec("flashRepay", ["attacker"], {"": [0]}, weight=2,
                   description="repay the flash loan or revert"),
            OpSpec("donate", ["attacker"], {"amount": [100, 500, 1000]}, weight=4,
                   description="add base to the stake pool without minting LP"),
            OpSpec("deposit", ["attacker", "victim"],
                   {"amount": [1000, 5000, 10_000]}, weight=5,
                   description="deposit base into the Earn Pool for a share claim"),
            OpSpec("redeem", ["attacker", "victim"],
                   {"shares": [1000, 5000, 10_000]}, weight=5,
                   description="redeem a share claim at the pool's own price"),
            OpSpec("syncRate", ["victim"], {"": [0]}, weight=1,
                   description="the protocol's periodic job: store the live rate"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _credit_rate(self, st: StakeRateState) -> int:
        """Vulnerable: the Earn Pool credits at the rate it last stored."""
        return st.stored_rate

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "claim-credited-near-live-rate",
                "a share claim is credited within the deviation bound of the live rate",
                lambda st: st.stale_credits == 0,
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "share-price-never-falls",
                "the pool's share price never falls, so no holder absorbs another's credit",
                lambda st: st.price_drops == 0,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: StakeRateState, op: str, actor: str, params: dict[str, Any]) -> None:
        self._apply(st, op, actor, params)
        self._note_price(st)

    def _apply(self, st: StakeRateState, op: str, actor: str, params: dict[str, Any]) -> None:
        st.last_credit = 0
        if op == "flashBorrow":
            amount = int(params["amount"])
            st.wallet[actor] = st.wallet.get(actor, 0) + amount
            st.flash_debt += amount
            return
        if op == "flashRepay":
            if st.flash_debt <= 0 or st.wallet.get(actor, 0) < st.flash_debt:
                return
            st.wallet[actor] -= st.flash_debt
            st.flash_debt = 0
            return
        if op == "donate":
            amount = int(params["amount"])
            if st.wallet.get(actor, 0) < amount:
                return
            st.wallet[actor] -= amount
            st.pool_base += amount
            return
        if op == "deposit":
            amount = int(params["amount"])
            if st.wallet.get(actor, 0) < amount:
                return
            rate = self._credit_rate(st)
            if abs(rate - st.pool_price) > DEVIATION_TOLERANCE:
                st.stale_credits += 1
            credited = amount * SCALE // max(1, rate)
            st.wallet[actor] -= amount
            st.shares[actor] = st.shares.get(actor, 0) + credited
            st.earn_base += amount
            st.last_credit = credited
            return
        if op == "redeem":
            wanted = int(params["shares"])
            held = st.shares.get(actor, 0)
            if held <= 0 or st.total_shares <= 0:
                return
            burned = min(wanted, held)
            payout = burned * st.earn_value // st.total_shares
            if payout > st.earn_base:
                return
            st.shares[actor] = held - burned
            st.earn_base -= payout
            st.wallet[actor] = st.wallet.get(actor, 0) + payout
            return
        if op == "syncRate":
            st.stored_rate = st.pool_price

    def _note_price(self, st: StakeRateState) -> None:
        """Record a step that lowered the share price (a holder's loss)."""
        price = st.pool_price
        if price + 1 < st.price_high:
            st.price_drops += 1
        else:
            st.price_high = max(st.price_high, price)

    def snapshot(self, st: StakeRateState) -> dict[str, Any]:
        return {
            "pool_base": st.pool_base,
            "pool_lp": st.pool_lp,
            "live_rate": st.live_rate,
            "stored_rate": st.stored_rate,
            "earn_value": st.earn_value,
            "pool_price": st.pool_price,
            "shares": dict(st.shares),
            "wallet": dict(st.wallet),
            "flash_debt": st.flash_debt,
            "stale_credits": st.stale_credits,
            "last_credit": st.last_credit,
            "price_high": st.price_high,
            "price_drops": st.price_drops,
        }


class GuardedStakeRateGap(StakeRateGap):
    """Same pool, but the claim is credited at the live rate."""

    name = "stake-rate-gap-guarded"

    def _credit_rate(self, st: StakeRateState) -> int:
        return st.pool_price


# --------------------------------------------------------------------------- #
# 2. Native-yield mint -- supply no asset backs, bridged out before reconcile
# --------------------------------------------------------------------------- #

@dataclass
class NativeYieldState:
    supply: int = 0
    backing: int = 0
    wallet: dict[str, int] = field(default_factory=dict)
    bridged_remote: int = 0
    unbacked_mints: int = 0
    unbacked_bridges: int = 0
    last_mint: int = 0


class NativeYieldMint(PureState, Target):
    """A chain's native-yield module that mints yield no asset backs.

    The module credits accrued yield by minting its token. A correct module only
    mints against a *realised* reserve surplus (``backing - supply``) and only
    bridges out supply that a burn or lock backs. The vulnerable module mints for
    any claim and lets the bridge credit the destination for the unbacked supply,
    so the attacker creates tokens that never existed and moves them off-chain
    before anyone reconciles the reserve.
    """

    name = "native-yield-mint"
    ACTORS = ["attacker", "victim"]

    def reset(self) -> NativeYieldState:
        st = NativeYieldState()
        st.supply = 1000
        st.backing = 1000
        st.wallet = {"attacker": 0, "victim": 1000}
        st.bridged_remote = 0
        st.unbacked_mints = 0
        st.unbacked_bridges = 0
        st.last_mint = 0
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("accrueYield", ["attacker"],
                   {"amount": [100, 500, 1000]}, weight=5,
                   description="credit accrued native yield to the caller"),
            OpSpec("depositBacking", ["attacker", "victim"],
                   {"amount": [100, 500, 1000]}, weight=3,
                   description="add real assets to the reserve"),
            OpSpec("bridgeOut", ["attacker"],
                   {"amount": [100, 500, 1000]}, weight=5,
                   description="burn/lock supply locally and credit the destination"),
            OpSpec("redeem", ["attacker", "victim"],
                   {"amount": [100, 500, 1000]}, weight=2,
                   description="redeem supply for reserve assets"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _backed(self, st: NativeYieldState, amount: int) -> bool:
        """Vulnerable: a mint is never checked against the reserve."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "supply-never-exceeds-backing",
                "the native supply is always covered by reserve assets",
                lambda st: st.supply <= st.backing,
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "bridge-credit-never-exceeds-backing",
                "the credit issued on the destination never exceeds the backing "
                "locked or burned on the source",
                lambda st: st.bridged_remote <= st.backing,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: NativeYieldState, op: str, actor: str, params: dict[str, Any]) -> None:
        st.last_mint = 0
        if op == "accrueYield":
            amount = int(params["amount"])
            if not self._backed(st, amount):
                return
            st.supply += amount
            st.wallet[actor] = st.wallet.get(actor, 0) + amount
            st.last_mint = amount
            if st.supply > st.backing:
                st.unbacked_mints += 1
            return
        if op == "depositBacking":
            amount = int(params["amount"])
            if st.wallet.get(actor, 0) < amount:
                return
            st.wallet[actor] -= amount
            st.backing += amount
            return
        if op == "bridgeOut":
            amount = int(params["amount"])
            if st.wallet.get(actor, 0) < amount:
                return
            st.wallet[actor] -= amount
            st.supply -= amount
            st.bridged_remote += amount
            if st.bridged_remote > st.backing:
                st.unbacked_bridges += 1
            return
        if op == "redeem":
            amount = int(params["amount"])
            if st.wallet.get(actor, 0) < amount or st.backing < amount:
                return
            st.wallet[actor] -= amount
            st.backing -= amount
            st.supply -= amount

    def snapshot(self, st: NativeYieldState) -> dict[str, Any]:
        return {
            "supply": st.supply,
            "backing": st.backing,
            "wallet": dict(st.wallet),
            "bridged_remote": st.bridged_remote,
            "unbacked_mints": st.unbacked_mints,
            "unbacked_bridges": st.unbacked_bridges,
            "last_mint": st.last_mint,
        }


class GuardedNativeYieldMint(NativeYieldMint):
    """Same module, but a mint needs a realised reserve surplus."""

    name = "native-yield-mint-guarded"

    def _backed(self, st: NativeYieldState, amount: int) -> bool:
        return st.backing - st.supply >= amount


# --------------------------------------------------------------------------- #
# 3. Bridge remote leg -- the destination credits what the source never backed
# --------------------------------------------------------------------------- #

@dataclass
class BridgeState:
    """Both sides of a bridge, so the *remote* credit is modelled, not assumed.

    ``supply``/``backing`` are the source chain's token and reserve;
    ``remote_supply``/``remote_backing`` are the destination's. A bridge-out
    moves the burned amount of *backing* with the burn, so the aggregate is
    preserved by a backed transfer and broken only by supply that was never
    backed. ``backed_locked`` counts the burns the source reserve covered.
    """

    supply: int = 0
    backing: int = 0
    remote_supply: int = 0
    remote_backing: int = 0
    backed_locked: int = 0
    wallet: dict[str, int] = field(default_factory=dict)
    remote_wallet: dict[str, int] = field(default_factory=dict)
    unbacked_mints: int = 0
    last_credit: int = 0


class BridgeRemoteCredit(PureState, Target):
    """ApeChain, with the destination in the model.

    The source mints unbacked supply; the bridge burns it and credits the
    destination; the destination pays its own reserve for the credit. A model
    that stops at the source cannot see where the loss lands, which is why a
    source-only witness was never the whole claim. The invariant is the
    aggregate one: everything that exists on either chain is covered by
    everything that backs it.
    """

    name = "bridge-remote-credit"
    ACTORS = ["attacker", "victim"]

    def reset(self) -> BridgeState:
        st = BridgeState()
        st.supply = 1000
        st.backing = 1000
        st.remote_supply = 1000
        st.remote_backing = 1000
        st.backed_locked = 0
        st.wallet = {"attacker": 0, "victim": 1000}
        st.remote_wallet = {"attacker": 0, "victim": 0}
        st.unbacked_mints = 0
        st.last_credit = 0
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("mint", ["attacker"],
                   {"amount": [100, 500, 1000]}, weight=5,
                   description="mint native yield (vulnerable: no backing check)"),
            OpSpec("depositBacking", ["attacker", "victim"],
                   {"amount": [100, 500, 1000]}, weight=3,
                   description="add real assets to the source reserve"),
            OpSpec("bridgeOut", ["attacker", "victim"],
                   {"amount": [100, 500, 1000]}, weight=5,
                   description="burn on the source and credit the destination"),
            OpSpec("redeemRemote", ["attacker", "victim"],
                   {"amount": [100, 500, 1000]}, weight=2,
                   description="pay the destination reserve for credited supply"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _backed(self, st: BridgeState, amount: int) -> bool:
        """Vulnerable: a mint is never checked against the reserve."""
        return True

    def _lock_backed(self, st: BridgeState, amount: int) -> bool:
        """Vulnerable: an unbacked burn still moves the source's reserve out."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "aggregate-supply-backed",
                "the supply on both chains never exceeds the backing on both",
                lambda st: st.supply + st.remote_supply
                <= st.backing + st.remote_backing,
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "remote-credit-requires-a-backed-lock",
                "the destination credits only supply the source locked with a "
                "reserve behind it",
                lambda st: st.remote_supply
                <= st.remote_backing + st.backed_locked,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: BridgeState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        st.last_credit = 0
        if op == "mint":
            amount = int(params["amount"])
            if not self._backed(st, amount):
                return
            st.supply += amount
            st.wallet[actor] = st.wallet.get(actor, 0) + amount
            if st.supply > st.backing:
                st.unbacked_mints += 1
            return
        if op == "depositBacking":
            amount = int(params["amount"])
            if st.wallet.get(actor, 0) < amount:
                return
            st.wallet[actor] -= amount
            st.backing += amount
            return
        if op == "bridgeOut":
            amount = int(params["amount"])
            if st.wallet.get(actor, 0) < amount:
                return
            if not self._lock_backed(st, amount):
                return
            st.wallet[actor] -= amount
            st.supply -= amount
            st.remote_supply += amount
            st.remote_wallet[actor] = st.remote_wallet.get(actor, 0) + amount
            # A backed lock moves the reserve with the burn; that is what keeps
            # the aggregate intact across a legitimate transfer.
            st.backing -= amount
            st.remote_backing += amount
            st.backed_locked += amount
            st.last_credit = amount
            return
        if op == "redeemRemote":
            amount = int(params["amount"])
            if (st.remote_wallet.get(actor, 0) < amount
                    or st.remote_backing < amount):
                return
            st.remote_wallet[actor] -= amount
            st.remote_backing -= amount
            st.remote_supply -= amount

    def snapshot(self, st: BridgeState) -> dict[str, Any]:
        return {
            "supply": st.supply,
            "backing": st.backing,
            "remote_supply": st.remote_supply,
            "remote_backing": st.remote_backing,
            "backed_locked": st.backed_locked,
            "wallet": dict(st.wallet),
            "remote_wallet": dict(st.remote_wallet),
            "unbacked_mints": st.unbacked_mints,
            "last_credit": st.last_credit,
        }


class GuardedBridgeRemoteCredit(BridgeRemoteCredit):
    """Same bridge, but a mint needs a surplus and a credit a covered reserve."""

    name = "bridge-remote-credit-guarded"

    def _backed(self, st: BridgeState, amount: int) -> bool:
        return st.backing - st.supply >= amount

    def _lock_backed(self, st: BridgeState, amount: int) -> bool:
        return st.backing >= amount
