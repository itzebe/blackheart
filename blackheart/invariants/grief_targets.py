"""Three executable targets for control-flow classes the ledger did not model.

* ``gas-griefing-63-64`` -- a contract forwards *all* its remaining gas to an
  untrusted callee and then still has cleanup to run. EIP-150 lets the callee
  consume 63/64 of what it is given, so the caller is left with 1/64 and cannot
  finish its own bookkeeping. The arithmetic is not just asserted: the mechanism
  is replayed on a real EVM in ``tests/fixtures/gas_griefing`` and run by
  ``tests/test_gas_griefing_live.py``.
* ``rate-limit-bypass`` -- a bridge caps each transaction but not the rate over a
  window, so one large transfer is split into several that each pass. The model
  carries a **refilling bucket** and a sliding-window invariant, not a fixed
  window: waiting is free, so the attacker may advance the clock.
* ``selector-clash`` -- a proxy's own function shares a 4-byte selector with an
  implementation function, so the implementation function is shadowed and can
  never be called through the proxy. The selector is **derived** from real
  signatures by ``blackheart.ingest.selector_clash`` (``blackheart
  selector-clash``), never assumed.

Each pair differs in one method. Every fixture is pure state; no I/O, no funds.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target

# --------------------------------------------------------------------------- #
# gas griefing (EIP-150 63/64)
# --------------------------------------------------------------------------- #

GAS_BUDGET = 64_000
CLEANUP_COST = 2_000


@dataclass
class GasState:
    partial: bool = False
    cleaned: bool = False


class GasGriefing(PureState, Target):
    """A contract that forwards all remaining gas and still has cleanup to do."""

    name = "gas-griefing-63-64"
    ACTORS = ["attacker"]

    def reset(self) -> GasState:
        return GasState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("trigger", ["attacker"], {"burn": [GAS_BUDGET]}, weight=6,
                   description="call a contract that forwards all gas to the caller's callback"),
        ]

    def _forwarded_gas(self, budget: int) -> int:
        """Vulnerable: every unit of gas is forwarded to the untrusted callee."""
        return budget

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "state-not-left-partial",
                "a call that forwards all its gas still has enough left to run its "
                "own cleanup",
                lambda st: not st.partial,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: GasState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "trigger":
            return
        budget = int(params["burn"])
        forwarded = self._forwarded_gas(budget)
        # EIP-150: the callee may consume 63/64 of the gas it is given.
        remaining = budget - (forwarded * 63) // 64
        if remaining < CLEANUP_COST:
            st.partial = True
        else:
            st.cleaned = True

    def snapshot(self, st: GasState) -> dict[str, Any]:
        return {"partial": st.partial, "cleaned": st.cleaned}


class GuardedGasGriefing(GasGriefing):
    """The control: a reserve is kept back from the untrusted call."""

    name = "gas-griefing-63-64-guarded"

    def _forwarded_gas(self, budget: int) -> int:
        """Guarded: half the budget is forwarded, so cleanup always has gas."""
        return budget // 2


# --------------------------------------------------------------------------- #
# bridge rate-limit bypass (refilling bucket, sliding-window invariant)
# --------------------------------------------------------------------------- #

WINDOW_BLOCKS = 10
CAPACITY = 1_000
REFILL_PER_BLOCK = 100
PER_TX_LIMIT = 300


@dataclass
class RateState:
    block: int = 0
    tokens: int = CAPACITY
    last_refill: int = 0
    #: (block, amount) for every transfer that was accepted
    history: list[tuple[int, int]] = field(default_factory=list)
    bridged: int = 0


def _window_sum(st: RateState, blocks: int = WINDOW_BLOCKS) -> int:
    """Total bridged inside the trailing ``blocks`` blocks."""
    floor = st.block - blocks
    return sum(amount for block, amount in st.history if block >= floor)


class RateLimitBypass(PureState, Target):
    """A bridge that caps each transaction but never the rate over a window."""

    name = "rate-limit-bypass"
    ACTORS = ["attacker"]

    def reset(self) -> RateState:
        return RateState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("bridge", ["attacker"], {"amount": [PER_TX_LIMIT]}, weight=8,
                   description="bridge the per-transaction maximum, repeatedly"),
            OpSpec("advance", ["attacker"], {"blocks": [1, 5, 10]}, weight=2,
                   description="let blocks pass so the bucket refills"),
        ]

    def _refill(self, st: RateState) -> None:
        """Vulnerable: no bucket to refill -- the rate is never tracked."""
        return

    def _consume(self, st: RateState, amount: int) -> None:
        """Vulnerable: nothing is debited -- there is no bucket."""
        return

    def _accepts(self, st: RateState, amount: int) -> bool:
        """Vulnerable: only the per-transaction cap is checked."""
        return amount <= PER_TX_LIMIT

    def invariants(self) -> list[InvariantSpec]:
        # The sustainable rate is CAPACITY up front plus REFILL_PER_BLOCK per
        # block; anything above it over the window is a rate-limit bypass.
        ceiling = CAPACITY + REFILL_PER_BLOCK * WINDOW_BLOCKS
        return [
            InvariantSpec(
                "window-limit-respected",
                "the total bridged over any window never exceeds the bucket's "
                "capacity plus the refill earned in that window",
                lambda st: _window_sum(st) <= ceiling,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: RateState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "advance":
            st.block += int(params["blocks"])
            self._refill(st)
            return
        if op != "bridge":
            return
        amount = int(params["amount"])
        if not self._accepts(st, amount):
            return
        self._consume(st, amount)
        st.history.append((st.block, amount))
        st.bridged += amount

    def snapshot(self, st: RateState) -> dict[str, Any]:
        return {
            "block": st.block,
            "tokens": st.tokens,
            "bridged": st.bridged,
            "window_sent": _window_sum(st),
        }


class GuardedRateLimitBypass(RateLimitBypass):
    """The control: a refilling bucket caps the rate over the window."""

    name = "rate-limit-bypass-guarded"

    def _refill(self, st: RateState) -> None:
        elapsed = st.block - st.last_refill
        if elapsed > 0:
            st.tokens = min(CAPACITY, st.tokens + REFILL_PER_BLOCK * elapsed)
            st.last_refill = st.block

    def _accepts(self, st: RateState, amount: int) -> bool:
        self._refill(st)
        return amount <= PER_TX_LIMIT and amount <= st.tokens

    def _consume(self, st: RateState, amount: int) -> None:
        st.tokens -= amount


# --------------------------------------------------------------------------- #
# selector clash
# --------------------------------------------------------------------------- #

UPGRADE_TO = 0x3659CFE6


@dataclass
class SelectorState:
    reachable: dict[str, bool] = field(default_factory=dict)


class SelectorClash(PureState, Target):
    """A proxy function that shadows an implementation function of the same selector."""

    name = "selector-clash"
    ACTORS = ["attacker"]

    def reset(self) -> SelectorState:
        st = SelectorState()
        st.reachable = {"upgradeTo": True, "burn": True}
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("upgrade", ["attacker"], {"impl_selector": [UPGRADE_TO]}, weight=6,
                   description="point the proxy at an implementation whose selector "
                               "collides with the proxy's own upgradeTo"),
        ]

    def _clashes(self, selector: int) -> bool:
        """Vulnerable: the upgrade is accepted without checking for a clash."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "implementation-function-reachable",
                "every implementation function can still be called through the proxy",
                lambda st: all(st.reachable.values()),
                severity_if_broken="high",
            ),
        ]

    def step(self, st: SelectorState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "upgrade":
            return
        selector = int(params["impl_selector"])
        if self._clashes(selector):
            return
        # The proxy's own upgradeTo shares the selector, so `burn` is shadowed.
        st.reachable["burn"] = False

    def snapshot(self, st: SelectorState) -> dict[str, Any]:
        return {"reachable": dict(st.reachable)}


class GuardedSelectorClash(SelectorClash):
    """The control: an upgrade whose selector collides with the proxy is refused."""

    name = "selector-clash-guarded"

    def _clashes(self, selector: int) -> bool:
        return selector == UPGRADE_TO
