"""The capital primitive: $7, unlimited credit, one transaction.

The class the Morpho/SynFutures incident belongs to is not a missing guard. It is
that a protocol valued something at a price the attacker's *temporary* capital
could set, so the attacker's own balance is irrelevant and the revenue is bounded
by the protocol's liquidity. These tests pin that the engine funds the actor,
repays the loan before counting profit, requires the bundle to end flat, and never
reads a bounded or unmode llable target as clean.
"""

from __future__ import annotations

import subprocess
import sys

from blackheart.invariants.registry import make_target
from blackheart.value.flash import (
    INCOMPLETE,
    PROFITABLE,
    UNMODELLED,
    UNPROFITABLE,
    flash_bundles,
)


def test_the_incident_shape_is_found_with_seven_units_of_capital():
    report = flash_bundles(make_target("flash-atomic-drain"), depth=4)
    assert report.status == PROFITABLE
    best = report.best
    assert best is not None
    # The attacker's own capital is what the model seeds: seven.
    assert report.own_capital == 7
    assert best.borrowed > 100 * report.own_capital
    # The revenue is a share of the protocol's backing, not of the wallet.
    assert 0 < best.net <= report.backing
    assert "reserve-covers-claims" in best.broken
    # And the bundle ends flat: nothing is realised at a price it moved.
    assert best.unrealised == {}


def test_the_guarded_twin_is_not_profitable():
    report = flash_bundles(make_target("flash-atomic-drain-guarded"), depth=4)
    assert report.status != PROFITABLE
    assert report.best is None or report.best.net <= 0


def test_profit_is_counted_after_repayment_not_before():
    report = flash_bundles(make_target("flash-atomic-drain"), depth=4)
    best = report.best
    assert best.net == best.end_value - best.debt - report.own_capital
    # A bundle that cannot repay is not a profit, whatever it holds.
    for bundle in report.bundles:
        if bundle.status == PROFITABLE:
            assert bundle.net > 0 and bundle.debt > 0


def test_an_open_position_is_not_a_profit():
    """A bundle holding another asset is valued at a price it moved itself."""
    report = flash_bundles(make_target("flash-atomic-drain"), depth=3)
    for bundle in report.bundles:
        if bundle.unrealised:
            assert bundle.status != PROFITABLE


def test_a_bounded_search_is_incomplete_never_clean():
    report = flash_bundles(make_target("flash-atomic-drain"), depth=4, budget=50)
    assert report.status == INCOMPLETE
    assert "bounded miss" in report.note


def test_a_target_with_nowhere_to_land_the_loan_is_unmodelled():
    class _NoWallet:
        name = "no-wallet"

        class _Op:
            name = "poke"
            actors = ("attacker",)
            param_domain = {}

        def ops(self):
            return [self._Op()]

        def reset(self):
            return {}

        def snapshot(self, _state):
            return {"counter": 0}

        def step(self, *_args):
            return None

        def invariants(self):
            return []

    report = flash_bundles(_NoWallet())
    assert report.status == UNMODELLED
    assert "nowhere to land" in report.note


def test_the_cli_reports_profitable_and_unprofitable_apart():
    hit = subprocess.run([sys.executable, "-m", "blackheart", "flash",
                          "--target", "flash-atomic-drain", "--depth", "4"],
                         capture_output=True, text=True)
    assert hit.returncode == 0, hit.stdout + hit.stderr
    assert "PROFITABLE" in hit.stdout and "own" not in hit.stdout.split("PROFITABLE")[0]
    miss = subprocess.run([sys.executable, "-m", "blackheart", "flash",
                           "--target", "flash-atomic-drain-guarded", "--depth", "4"],
                          capture_output=True, text=True)
    assert miss.returncode == 1, miss.stdout + miss.stderr


def test_a_flash_capable_profile_funds_the_actor_in_the_adversary_search():
    from blackheart.adversary.profiles import profile
    from blackheart.adversary.search import search_for_profile

    search = search_for_profile(make_target("flash-atomic-drain"),
                                profile("opportunist"), max_sequences=60_000)
    assert search.flash, "a flashing profile did not carry the capital search"
    assert search.flash["own_capital"] == 7
    assert search.flash["status"] in (PROFITABLE, UNPROFITABLE, INCOMPLETE)
    # A profile that cannot borrow never reports a capital bundle.
    from blackheart.adversary.profiles import AdversaryProfile, Capability

    borrower_free = AdversaryProfile(
        name="no-credit", tier=profile("opportunist").tier,
        capabilities=frozenset({Capability.SUSTAINED_CAPITAL}),
        dwell_days=0, capital_units=0, opsec="none",
        summary="no credit line")
    quiet = search_for_profile(make_target("flash-atomic-drain"),
                               borrower_free, max_sequences=5_000)
    assert quiet.flash == {}
