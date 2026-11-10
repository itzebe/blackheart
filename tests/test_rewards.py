"""Regression tests for the reward engine (``blackheart.rewards``).

Covers the Google exceptional-quality model and the fail-closed behaviour required
before any reward number is shown to a human.
"""

from __future__ import annotations

import pytest

from blackheart import rewards as R


def google() -> R.RewardProgram:
    p = R.load_program("google-vrp")
    assert p is not None, "google-vrp reward program must be registered"
    return p


def cloud() -> R.RewardProgram:
    p = R.load_program("google-cloud-vrp")
    assert p is not None, "google-cloud-vrp reward program must be registered"
    return p


# --- base reward is never changed by the quality model ----------------------

def test_base_reward_is_untouched_for_good_quality():
    r = R.estimate(google(), "S0", "T0", quality=R.GOOD)
    assert r["base"] == 101010
    assert r["total"] == 101010
    assert r["bonus"] == 0.0


def test_low_quality_applies_point_eight_factor():
    r = R.estimate(google(), "C0", "T2", quality=R.LOW)
    assert r["base"] == 10000
    assert r["total"] == pytest.approx(8000)


# --- the five worked examples from the brief --------------------------------

@pytest.mark.parametrize("base,expected_bonus,expected_total", [
    (5000, 1000, 6000),
    (10000, 2000, 12000),
    (25000, 5000, 30000),
    (50000, 5000, 55000),
    (100000, 5000, 105000),
])
def test_brief_worked_examples(base, expected_bonus, expected_total):
    """Base -> exceptional bonus -> total, using the published 20% / $5,000 cap."""
    qm = google().quality_model
    assert qm.exceptional_bonus(base) == expected_bonus
    assert base + qm.exceptional_bonus(base) == expected_total


# --- boundary conditions ----------------------------------------------------

def test_below_25k_uncapped():
    qm = google().quality_model
    assert qm.exceptional_bonus(10000) == 2000          # 20% of 10,000
    assert qm.exceptional_bonus(24999) == pytest.approx(4999.8)


def test_exactly_25k_hits_cap_exactly():
    qm = google().quality_model
    assert qm.exceptional_bonus(25000) == 5000          # 20% == cap, no truncation


def test_above_25k_cap_enforced():
    qm = google().quality_model
    assert qm.exceptional_bonus(50000) == 5000
    assert qm.exceptional_bonus(250000) == 5000


def test_cap_flag_reported_when_capped():
    r = R.estimate(google(), "S0", "T0", quality=R.EXCEPTIONAL)
    assert r["base"] == 101010
    assert r["bonus"] == 5000
    assert r["total"] == 106010
    assert r["cap_applied"] is True


def test_cap_not_flagged_when_below():
    r = R.estimate(google(), "C0", "T2", quality=R.EXCEPTIONAL)  # base 10,000
    assert r["bonus"] == 2000
    assert r["total"] == 12000
    assert r["cap_applied"] is False


def test_google_rules_worked_example_matches():
    """The rules state: $101,010 * 1.2 (cap applied) = $106,010."""
    r = R.estimate(google(), "S0", "T0", quality=R.EXCEPTIONAL)
    assert r["total"] == 106010


# --- effective date behaviour ----------------------------------------------

def test_model_applies_before_and_after_when_date_unverified():
    """The 2026-11-05 date is not corroborated, so it must not gate the estimate.

    Both a pre- and a post-date submission receive the current published model, and
    the result carries a note that the date is unverified.
    """
    for when in ("2026-10-01", "2026-11-06", "2027-01-01"):
        r = R.estimate(google(), "C0", "T2", quality=R.EXCEPTIONAL, submitted_on=when)
        assert r["total"] == 12000
        assert any("NOT corroborated" in n for n in r["notes"])


def test_dated_model_gates_when_date_is_verified():
    """If a date *were* verified, submissions before it would not get the bonus."""
    p = google()
    p.quality_model.effective_from_verified = True
    before = R.estimate(p, "C0", "T2", quality=R.EXCEPTIONAL, submitted_on="2026-11-04")
    after = R.estimate(p, "C0", "T2", quality=R.EXCEPTIONAL, submitted_on="2026-11-05")
    assert before["total"] == 10000          # no exceptional bonus before the date
    assert after["total"] == 12000           # 20% bonus from the date onward
    assert any("before the effective date" in n for n in before["notes"])


# --- non-exceptional findings ----------------------------------------------

def test_non_exceptional_findings_get_no_bonus():
    for q in (R.LOW, R.GOOD):
        r = R.estimate(google(), "S2b", "T2", quality=q)
        assert r["bonus"] == 0.0


# --- unrelated programs -----------------------------------------------------

def test_unrelated_program_without_quality_model_is_not_adjusted():
    p = R.RewardProgram(
        id="example-bounty", name="Example", tiers=["standard"],
        categories={"generic": {"standard": 1000}},
        quality_model=None,
    )
    r = R.estimate(p, "generic", "standard", quality=R.EXCEPTIONAL)
    assert r["total"] == 1000
    assert r["bonus"] == 0.0
    assert any("no published quality model" in n for n in r["notes"])


# --- missing / uncertain information fails closed ---------------------------

def test_unknown_program_yields_unknown():
    r = R.estimate(None, "S0", "T0", quality=R.EXCEPTIONAL)
    assert r["base"] == R.UNKNOWN
    assert r["total"] == R.UNKNOWN


def test_unknown_category_yields_unknown():
    r = R.estimate(google(), "NOPE", "T0", quality=R.EXCEPTIONAL)
    assert r["total"] == R.UNKNOWN
    assert any("not defined" in n for n in r["notes"])


def test_unknown_tier_yields_unknown():
    r = R.estimate(google(), "S0", "T9", quality=R.EXCEPTIONAL)
    assert r["total"] == R.UNKNOWN


def test_unknown_quality_yields_unknown():
    r = R.estimate(google(), "S0", "T0", quality="legendary")
    assert r["total"] == R.UNKNOWN


def test_range_category_uses_upper_bound_and_says_so():
    r = R.estimate(cloud(), "S0a", "IT1", quality=R.GOOD)
    assert r["base"] == 101010
    assert any("range" in n for n in r["notes"])


# --- honesty ----------------------------------------------------------------

def test_every_estimate_is_labelled_an_estimate():
    r = R.estimate(google(), "S0", "T0", quality=R.EXCEPTIONAL)
    assert r["is_estimate"] is True
    assert "not a guaranteed payment" in r["disclaimer"]


def test_no_estimate_ever_claims_a_guarantee():
    for q in (R.LOW, R.GOOD, R.EXCEPTIONAL):
        r = R.estimate(cloud(), "S0b", "IT1", quality=q)
        assert "guarantee" in r["disclaimer"]


# --- registry integrity -----------------------------------------------------

def test_registry_programs_record_official_rules_url_and_hash():
    for pid in ("google-vrp", "google-cloud-vrp"):
        p = R.load_program(pid)
        assert p is not None
        assert p.rules_url.startswith("https://bughunters.google.com/about/rules/")
        assert len(p.rules_sha256) == 64
        assert p.quality_model is not None
        assert p.quality_model.exceptional_bonus_cap == 5000.0
        assert p.quality_model.exceptional_bonus_rate == 0.2
        # the date must be recorded but flagged unverified
        assert p.quality_model.effective_from == "2026-11-05"
        assert p.quality_model.effective_from_verified is False
