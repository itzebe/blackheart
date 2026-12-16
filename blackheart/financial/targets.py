"""Two executable financial-model classes: the code is right, the model is wrong.

Each class ships a **vulnerable** model and a **guarded** twin that differs in the
valuation and venue its settlement path uses, so the contrast isolates the model
defect rather than a parser quirk. The invariants are about *money*, not about a
variable: a claim is credited and paid at one valuation, the share price never
falls, and no unprivileged participant's position grows while the external price
is held still.

Read ``blackheart/financial/__init__.py`` for what the class is and what these
models do not prove.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from ..invariants.engine import InvariantSpec, OpSpec, PureState, Target

#: Rates are parts per thousand, so 1000 == 1.000.
SCALE = 1000

#: A liquidation may move the pool price by this much (0.5%) before it counts.
PRICE_BOUND = 5


# --------------------------------------------------------------------------- #
# 1. Valuation inconsistency -- pay at one rate, book at another (Hylo)
# --------------------------------------------------------------------------- #

@dataclass
class ValuationState:
    """An Earn Pool holding a liquid asset, with two valuations of it."""

    wallet: dict[str, int] = field(default_factory=dict)
    shares: dict[str, int] = field(default_factory=dict)
    pool_lst: int = 0
    book_rate: int = SCALE
    initial_value: dict[str, int] = field(default_factory=dict)
    initial_share_price: int = 0
    mismatches: int = 0
    price_falls: int = 0
    max_gain: int = 0
    last_book: int = 0
    last_paid: int = 0

    @property
    def total_shares(self) -> int:
        return sum(self.shares.values())

    @property
    def share_price(self) -> int:
        """The pool's book value per share, at the rate it books the asset."""
        if self.total_shares <= 0:
            return self.initial_share_price or SCALE
        book_value = self.pool_lst * self.book_rate // SCALE
        return book_value * SCALE // self.total_shares

    def value_of(self, actor: str) -> int:
        """The actor's position marked at the pool's own book valuation."""
        return (self.wallet.get(actor, 0)
                + self.shares.get(actor, 0) * self.share_price // SCALE)


class ValuationInconsistency(PureState, Target):
    """A pool that credits a claim at one valuation and pays it out at another.

    The pool holds one asset. It **credits** a deposit at the rate it books the
    asset (``BOOK_RATE``) and **pays** a withdrawal at the rate it buys the asset
    (``PAY_RATE``). Both rates are the protocol's own, both are live, nothing is
    stale, and no external price moves. A participant deposits, is credited at
    the book rate, withdraws at the pay rate, and walks away with more of the
    asset than they brought; the pool's holdings fall while its book value says
    it is whole, so every other holder's claim is diluted.

    This is the Hylo shape: "paying for hyloSOL at one exchange rate and valuing
    it on its books at another", with the Earn Pool depositors covering the
    difference. The defect is in the model, not the implementation.
    """

    name = "valuation-inconsistency"
    ACTORS = ["attacker", "victim"]
    BOOK_RATE = 1000
    PAY_RATE = 870

    def reset(self) -> ValuationState:
        st = ValuationState()
        st.pool_lst = 100_000
        st.shares = {"attacker": 0, "victim": 100_000}
        st.wallet = {"attacker": 50_000, "victim": 0}
        st.book_rate = self._rate("book")
        st.initial_share_price = st.share_price
        st.initial_value = {"attacker": 50_000, "victim": 100_000}
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", self.ACTORS, {"amount": [1000, 5000, 10_000]},
                   weight=5,
                   description="deposit the asset and be credited a share claim"),
            OpSpec("withdraw", self.ACTORS, {"shares": [1000, 5000, 10_000]},
                   weight=5,
                   description="redeem a share claim for the asset"),
        ]

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "single-valuation",
                "a claim is credited and paid at the same valuation of the asset",
                lambda st: st.mismatches == 0,
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "share-price-never-falls",
                "the pool's share price never falls, so no holder absorbs another's credit",
                lambda st: st.price_falls == 0,
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "no-unpriced-extraction",
                "no unprivileged position grows while the external price is unchanged",
                lambda st: st.max_gain <= 0,
                severity_if_broken="critical",
            ),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rate(self, kind: str) -> int:
        """Vulnerable: the rate used to pay differs from the rate used to book."""
        return self.PAY_RATE if kind == "pay" else self.BOOK_RATE

    def step(self, st: ValuationState, op: str, actor: str, params: dict[str, Any]) -> None:
        st.last_book = 0
        st.last_paid = 0
        if op == "deposit":
            amount = int(params["amount"])
            if st.wallet.get(actor, 0) < amount or amount <= 0:
                return
            price = st.share_price or SCALE
            credited = (amount * self._rate("book") // SCALE) * SCALE // price
            st.wallet[actor] -= amount
            st.pool_lst += amount
            st.shares[actor] = st.shares.get(actor, 0) + credited
        elif op == "withdraw":
            want = int(params["shares"])
            if want <= 0 or st.shares.get(actor, 0) < want:
                return
            book_amount = want * st.share_price // SCALE
            rate = max(1, self._rate("pay"))
            paid = book_amount * SCALE // rate
            if paid > st.pool_lst:
                # The pool cannot pay: the transaction reverts and no state moves.
                return
            st.last_book, st.last_paid = book_amount, paid
            if paid != book_amount:
                st.mismatches += 1
            st.shares[actor] -= want
            st.pool_lst -= paid
            st.wallet[actor] = st.wallet.get(actor, 0) + paid
        self._mark(st)

    def _mark(self, st: ValuationState) -> None:
        if st.share_price < st.initial_share_price:
            st.price_falls = 1
        gain = max((st.value_of(actor) - st.initial_value.get(actor, 0)
                    for actor in self.ACTORS), default=0)
        st.max_gain = max(st.max_gain, gain)

    def snapshot(self, st: ValuationState) -> dict[str, Any]:
        return {
            "pool_lst": st.pool_lst,
            "share_price": st.share_price,
            "total_shares": st.total_shares,
            "wallet": dict(st.wallet),
            "shares": dict(st.shares),
            "mismatches": st.mismatches,
            "price_falls": st.price_falls,
            "max_gain": st.max_gain,
            "last_book": st.last_book,
            "last_paid": st.last_paid,
        }


class GuardedValuationInconsistency(ValuationInconsistency):
    """Same pool, one valuation: the rate used to pay is the rate used to book."""

    name = "valuation-inconsistency-guarded"

    def _rate(self, kind: str) -> int:
        return self.BOOK_RATE


# --------------------------------------------------------------------------- #
# 2. Mechanism feedback -- the liquidation trades in the pool it prices (Omnipair)
# --------------------------------------------------------------------------- #

@dataclass
class FeedbackState:
    """A constant-product pool that prices the collateral a lending market seizes."""

    pool_base: int = 0
    pool_quote: int = 0
    lp_supply: int = 0
    lp_balance: dict[str, int] = field(default_factory=dict)
    collateral: int = 0
    debt: int = 0
    wallet: dict[str, int] = field(default_factory=dict)
    initial_value: dict[str, int] = field(default_factory=dict)
    liquidation_price_moves: int = 0
    wrongful_liquidations: int = 0
    mechanism_triggered: int = 0
    lp_mark_moves: int = 0
    liquidations: int = 0
    last_proceeds: int = 0

    @property
    def pool_price(self) -> int:
        """The pool's own price of the base asset, in quote units scaled."""
        if self.pool_base <= 0:
            return 0
        return self.pool_quote * SCALE // self.pool_base

    def collateral_value_at(self, price: int) -> int:
        """The seized collateral marked at ``price``."""
        return self.collateral * price // SCALE

    def lp_value(self, oracle: int) -> int:
        """The LP claim marked at the *external* price, so a fall is real."""
        base_value = self.pool_base * oracle // SCALE
        return base_value + self.pool_quote


class MechanismFeedback(PureState, Target):
    """A lending market whose liquidation sells the collateral into the pool.

    The pool prices the collateral; a liquidation executes the seized collateral
    **into that same pool**. So the mechanism moves the price every LP is marked
    against, and it also moves the price that decides whether the next borrower
    is liquidatable. An unprivileged participant sells into the pool until a
    borrower is under water, liquidates, and the LP absorbs the difference while
    the external market price never moves. That is the Omnipair shape: LP losses
    attributable to the liquidation mechanism itself, by design, in code that
    does exactly what it says.
    """

    name = "mechanism-feedback"
    ORACLE_PRICE = 1000          # quote per base, external and constant
    FEE = 3                      # 0.3% pool fee, parts per thousand
    LTV = 800                    # a loan is liquidatable below 80% collateralisation

    def reset(self) -> FeedbackState:
        st = FeedbackState()
        st.pool_base, st.pool_quote = 100_000, 100_000
        st.lp_supply = 100_000
        st.lp_balance = {"victim": 100_000}
        st.collateral, st.debt = 12_000, 9_500
        st.wallet = {"attacker": 50_000}
        st.initial_value = {"attacker": 50_000 * self.ORACLE_PRICE // SCALE}
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("sell", ["attacker"], {"amount": [10_000, 30_000, 40_000]},
                   weight=4, description="sell base into the pool that prices it"),
            OpSpec("liquidate", ["attacker"], {"": [0]}, weight=5,
                   description="liquidate the borrower, executing the seized collateral"),
            OpSpec("buy", ["attacker"], {"amount": [10_000, 30_000]}, weight=2,
                   description="buy base back out of the pool"),
        ]

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "liquidation-does-not-move-the-price",
                "a liquidation leaves the pool's price within the deviation bound",
                lambda st: st.liquidation_price_moves == 0,
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "solvent-position-not-liquidated",
                "a position that is solvent at the external price is never liquidated",
                lambda st: st.wrongful_liquidations == 0,
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "mechanism-does-not-create-the-condition",
                "a liquidation is not triggered by a price the mechanism itself moved",
                lambda st: st.mechanism_triggered == 0,
                severity_if_broken="high",
            ),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _liquidation(self, st: FeedbackState, collateral: int) -> tuple[int, int, bool]:
        """``(collateral value, sale proceeds, did the sale hit the pool)``.

        Vulnerable: value and proceeds both come from the pool the attacker can
        move. Guarded: both come from the external oracle, and the sale is routed
        off the pool.
        """
        price = st.pool_price
        value = collateral * price // SCALE
        proceeds = self._pool_sell(st, collateral)
        return value, proceeds, True

    def _pool_sell(self, st: FeedbackState, amount: int) -> int:
        """Sell ``amount`` base into the constant-product pool; return quote out."""
        if amount <= 0:
            return 0
        net = amount * (SCALE - self.FEE) // SCALE
        return st.pool_quote * net // (st.pool_base + net)

    def step(self, st: FeedbackState, op: str, actor: str, params: dict[str, Any]) -> None:
        st.last_proceeds = 0
        if op == "sell":
            amount = int(params["amount"])
            if st.wallet.get(actor, 0) < amount or amount <= 0:
                return
            out = self._pool_sell(st, amount)
            st.wallet[actor] -= amount
            st.pool_base += amount
            st.pool_quote -= out
            st.wallet.setdefault("attacker_quote", 0)
            st.wallet["attacker_quote"] += out
        elif op == "buy":
            amount = int(params["amount"])
            quote = st.wallet.get("attacker_quote", 0)
            if quote < amount or amount <= 0:
                return
            net = amount * (SCALE - self.FEE) // SCALE
            out = st.pool_base * net // (st.pool_quote + net)
            st.wallet["attacker_quote"] -= amount
            st.pool_quote += amount
            st.pool_base -= out
            st.wallet[actor] = st.wallet.get(actor, 0) + out
        elif op == "liquidate":
            value, proceeds, hits_pool = self._liquidation(st, st.collateral)
            if st.collateral <= 0 or value >= st.debt * self.LTV // SCALE:
                return
            price_before = st.pool_price
            seized = st.collateral
            if hits_pool:
                # ``_liquidation`` already executed the sale into the pool.
                st.pool_base += st.collateral
                st.pool_quote -= proceeds
            st.last_proceeds = proceeds
            paid = min(proceeds, st.debt)
            st.debt -= paid
            surplus = max(0, proceeds - paid)
            st.wallet["attacker_quote"] = st.wallet.get("attacker_quote", 0) + surplus
            st.collateral = 0
            st.liquidations += 1
            after = st.pool_price
            if price_before and abs(after - price_before) * SCALE > PRICE_BOUND * price_before:
                st.liquidation_price_moves = 1
                st.lp_mark_moves = 1
            if abs(price_before - self.ORACLE_PRICE) * SCALE > PRICE_BOUND * self.ORACLE_PRICE:
                st.mechanism_triggered = 1
            if seized * self.ORACLE_PRICE // SCALE >= st.debt * self.LTV // SCALE:
                # Solvent at the external price: the mechanism liquidated a
                # position the market never made unsafe.
                st.wrongful_liquidations = 1
        self._mark(st)

    def _mark(self, st: FeedbackState) -> None:
        pass

    def snapshot(self, st: FeedbackState) -> dict[str, Any]:
        return {
            "pool_base": st.pool_base,
            "pool_quote": st.pool_quote,
            "pool_price": st.pool_price,
            "oracle_price": self.ORACLE_PRICE,
            "lp_value": st.lp_value(self.ORACLE_PRICE),
            "lp_balance": dict(st.lp_balance),
            "collateral": st.collateral,
            "debt": st.debt,
            "wallet": dict(st.wallet),
            "liquidation_price_moves": st.liquidation_price_moves,
            "wrongful_liquidations": st.wrongful_liquidations,
            "mechanism_triggered": st.mechanism_triggered,
            "lp_mark_moves": st.lp_mark_moves,
            "liquidations": st.liquidations,
            "last_proceeds": st.last_proceeds,
        }


class GuardedMechanismFeedback(MechanismFeedback):
    """Same market, but the liquidation values and sells at the external price."""

    name = "mechanism-feedback-guarded"

    def _liquidation(self, st: FeedbackState, collateral: int) -> tuple[int, int, bool]:
        value = collateral * self.ORACLE_PRICE // SCALE
        return value, value, False


# --------------------------------------------------------------------------- #
# The class registry: what the class is, how it is broken, and its honest limit
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class FinancialClass:
    """One financial-model class, its executable pair, and what it cannot prove."""

    kind: str
    title: str
    #: The question the class answers, in the attacker's own words.
    question: str
    #: What the code does correctly, and what the model does wrongly.
    model_defect: str
    #: The source signals ``detect`` looks for.
    signals: tuple[str, ...]
    #: True when the exploit needs no code defect: correct code, wrong model.
    needs_code_bug: bool
    #: The measurement ``stress`` reports with the external price held constant.
    market_move_required: str
    invariant: str
    honest_limit: str
    reference: str = ""


FINANCIAL_CLASSES: tuple[FinancialClass, ...] = (
    FinancialClass(
        kind="valuation-inconsistency",
        title="the protocol pays for an asset at one valuation and books it at another",
        question=("Can I buy the asset at the valuation the protocol pays and redeem it "
                  "at the valuation the protocol books, in a loop, with the market price "
                  "unchanged?"),
        model_defect=("the deposit path credits a claim at the book rate while the "
                      "withdrawal path pays at a different rate; both are the protocol's "
                      "own, neither is stale, and the difference is paid by the holders "
                      "who were already in the pool"),
        signals=("a pay/buy rate and a book/valuation rate read in the same settlement path",
                 "a deposit that credits at one exchange rate and a redeem that pays at another",
                 "a stored or oracle rate used for the claim and a different one used for the payout"),
        needs_code_bug=False,
        market_move_required="0 (the discrepancy is a constant of the model)",
        invariant="single-valuation, share-price-never-falls, no-unpriced-extraction",
        honest_limit=("the model fixes the pool's own accounting; a protocol that values "
                      "through an external oracle needs its own reading of that oracle"),
        reference="Hylo, December 2025 (hyloSOL paid and booked at different rates)",
    ),
    FinancialClass(
        kind="mechanism-feedback",
        title="a mechanism trades in the pool whose reserves price the asset",
        question=("Can I make a mechanism (liquidation, fee, reward) trade into the pool "
                  "that prices the collateral, so the price moves and the LP absorbs a "
                  "loss while the external market price is unchanged?"),
        model_defect=("the liquidation path values the collateral and executes the sale "
                      "against the same reserves that price swaps, so the mechanism moves "
                      "the price it is settled against and can create its own trigger"),
        signals=("a liquidation or auction that swaps into the pool that provides the price",
                 "a price read from pool reserves and used to decide liquidatability",
                 "a collateral sale with no external venue, oracle price or slippage bound"),
        needs_code_bug=False,
        market_move_required="0 (the mechanism moves the price itself)",
        invariant=("liquidation-does-not-move-the-price, "
                   "solvent-position-not-liquidated, "
                   "mechanism-does-not-create-the-condition"),
        honest_limit=("the model is one pool and one borrower; a venue with several pools, "
                      "a TWAP or an external liquidation auction needs its own reading"),
        reference="Omnipair, 2026 (liquidations affect the reserves that price swaps)",
    ),
)

CLASSES_BY_KIND: dict[str, FinancialClass] = {c.kind: c for c in FINANCIAL_CLASSES}

#: The stress calculator that prices each detected class.
STRESS_MODEL_FOR: dict[str, str] = {
    "valuation-inconsistency": "dual-valuation",
    "mechanism-feedback": "liquidation-feedback",
}

#: The registered pair for each class, so a caller can run both sides.
PAIR_BUILDERS: dict[str, tuple[Callable[[], Target], Callable[[], Target]]] = {
    "valuation-inconsistency": (ValuationInconsistency, GuardedValuationInconsistency),
    "mechanism-feedback": (MechanismFeedback, GuardedMechanismFeedback),
}
