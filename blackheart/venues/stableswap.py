"""StableSwap (Curve) LP-mint math and the first-depositor donation it resists.

The exact integer ``get_D`` invariant and the ``add_liquidity`` mint of a
StableSwap-NG pool, transcribed from the Vyper. It answers one question: can an
attacker who is the first depositor donate collateral to inflate the pool and
make the next depositor's ``mint_amount`` unfair?

The arithmetic says no for any rational victim. A donation pushes the pool out
of balance; the invariant-based mint *rewards* the deposit that restores the
balance, so a balanced or rebalancing victim's shares are worth more, not less,
and the donation backfires on the attacker. Only a victim who deposits into the
already-abundant coin -- and sets no slippage floor -- loses a little, and that
loss is ordinary slippage the pool takes whoever is present. This is a
model-level negative, not a fork run.

The dynamic fee of ``add_liquidity`` is not modelled: it only lowers the
victim's mint by at most the fee rate, far too little to turn the measured
backfire into a profit. A donation extreme enough to push ``get_D`` past its
255-round budget instead makes the pool revert on the next deposit -- a griefing
dead-end with the attacker's own funds stuck, never a profit.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

PRECISION = 10**18
A_PRECISION = 100


def get_D(xp: Sequence[int], amp: int) -> int:
    """The StableSwap-NG invariant ``D`` -- exact transcription of ``get_D``.

    Uses ``A_PRECISION`` and ``Ann = amp * n`` (the NG formula), not the classic
    v1 ``amp * n**n`` form.
    """
    n = len(xp)
    total = sum(xp)
    if total == 0:
        return 0
    D = total
    ann = amp * n
    for _ in range(255):
        d_p = D
        for x in xp:
            d_p = d_p * D // x
        d_p //= n ** n
        d_prev = D
        D = ((ann * total // A_PRECISION) + d_p * n) * D // (
            ((ann - A_PRECISION) * D // A_PRECISION) + (n + 1) * d_p)
        if D > d_prev:
            if D - d_prev <= 1:
                return D
        elif d_prev - D <= 1:
            return D
    raise RuntimeError("get_D did not converge")


def get_D_mem(rates: Sequence[int], balances: Sequence[int], amp: int,
              precision: int = PRECISION) -> int:
    """``D`` over rate-scaled balances -- ``get_D_mem``."""
    return get_D([rates[i] * balances[i] // precision for i in range(len(balances))], amp)


def add_liquidity_mint(old_balances: Sequence[int], deposit: Sequence[int],
                       rates: Sequence[int], amp: int, total_supply: int,
                       precision: int = PRECISION) -> tuple[int, int, int]:
    """LP minted by ``add_liquidity`` without fees: ``(mint, D0, D1)``.

    The first deposit (``total_supply == 0``) mints ``D1``; a later deposit mints
    ``total_supply * (D1 - D0) / D0``.
    """
    d0 = get_D_mem(rates, old_balances, amp, precision)
    new_balances = [old_balances[i] + deposit[i] for i in range(len(old_balances))]
    d1 = get_D_mem(rates, new_balances, amp, precision)
    if total_supply == 0:
        return d1, d0, d1
    return total_supply * (d1 - d0) // d0, d0, d1


@dataclass(frozen=True)
class DonationOutcome:
    """The result of the first-depositor donation attack, in scaled units."""

    attacker_pnl: int
    victim_gain: int
    victim_mint: int

    @property
    def backfires(self) -> bool:
        return self.attacker_pnl < 0


def first_depositor_donation(
    first_deposit: Sequence[int],
    donation_coin: int,
    donation: int,
    victim_deposit: Sequence[int],
    rates: Sequence[int],
    amp: int,
    rebasing: bool,
    precision: int = PRECISION,
) -> DonationOutcome:
    """Attacker deposits first, donates, a victim deposits, the attacker exits.

    ``rebasing`` mirrors ``pool_contains_rebasing_tokens``: a rebasing pool reads
    live ``balanceOf`` and so sees the donation; a non-rebasing pool reads the
    cached ``stored_balances`` and does not -- the donation is stuck.
    """
    n = len(first_deposit)
    s0 = add_liquidity_mint([0] * n, first_deposit, rates, amp, 0, precision)[0]
    held = list(first_deposit)
    if rebasing:
        held[donation_coin] += donation
    victim_mint = add_liquidity_mint(held, victim_deposit, rates, amp, s0, precision)[0]
    total = s0 + victim_mint
    pool = [held[i] + victim_deposit[i] for i in range(n)]
    attacker_out = sum(pool[i] * s0 // total * rates[i] // precision for i in range(n))
    victim_out = sum(pool[i] * victim_mint // total * rates[i] // precision for i in range(n))
    attacker_cost = sum(first_deposit[i] * rates[i] // precision for i in range(n))
    attacker_cost += donation * rates[donation_coin] // precision  # spent either way
    victim_cost = sum(victim_deposit[i] * rates[i] // precision for i in range(n))
    return DonationOutcome(
        attacker_pnl=attacker_out - attacker_cost,
        victim_gain=victim_out - victim_cost,
        victim_mint=victim_mint,
    )
