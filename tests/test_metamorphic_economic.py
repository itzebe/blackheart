"""A metamorphic lead carries the universal value ledger.

The metamorphic engine measures a per-field delta; the value engine measures the
money. Attaching the shared account means a lead's impact is priced by the same
engine every other caller uses, and a target with no tracked capital says so
instead of reporting a profit of zero as if it were measured.
"""

from __future__ import annotations

from blackheart.invariants import registry
from blackheart.metamorphic import run_metamorphic
from blackheart.toolchain.enforce import self_test_authority


def test_a_lead_carries_a_priced_economic_account() -> None:
    with self_test_authority("valuation-inconsistency"):
        report = run_metamorphic(registry.make_target("valuation-inconsistency"))
    assert report.leads, "the valuation-inconsistency pair must produce a lead"
    for lead in report.leads:
        assert lead.economic.get("priced") is True
        assert lead.economic.get("attacker_profit", 0) > 0


def test_a_target_with_no_tracked_capital_says_unpriced() -> None:
    with self_test_authority("rounding-precision"):
        report = run_metamorphic(registry.make_target("rounding-precision"))
    assert report.leads
    for lead in report.leads:
        # Either the ledger tracked the capital and priced it, or it says it could
        # not -- never a silent zero presented as a measurement.
        assert "priced" in lead.economic
        if not lead.economic["priced"]:
            assert lead.economic.get("reason")


def test_the_guarded_twin_produces_no_lead_to_price() -> None:
    with self_test_authority("valuation-inconsistency-guarded"):
        report = run_metamorphic(
            registry.make_target("valuation-inconsistency-guarded"))
    assert not report.leads
