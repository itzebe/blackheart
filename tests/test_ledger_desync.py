"""The aggregate-ledger divergence class (EVAA Main Pool, December 2026).

The class: a protocol keeps a total beside a per-account ledger, one path updates
one without the other and does not revert, and a rate derived from the total then
explodes. These tests assert the model breaks, the guarded twin holds, the full
incident sequence is reachable, the source rules fire with a clean twin, and the
catalogue and coverage ledger name the same model.
"""

from __future__ import annotations

import pytest

from blackheart.doctrine import (
    LEDGER_DESYNC_DOCTRINE,
    LEDGER_DESYNC_QUESTIONS,
    doctrine_dict,
    doctrine_prompt_block,
)
from blackheart.incidents import INCIDENTS, get as find_incident
from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.accounting_targets import (
    GuardedLedgerDesync,
    LedgerDesync,
)
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.registry import make_target
from blackheart.scan.engine import scan_text


def _run(name: str, runs: int = 600, steps: int = 12):
    return StatefulFuzzer(make_target(name), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


# --------------------------------------------------------------------------- #
# The non-vacuity contrast
# --------------------------------------------------------------------------- #

def test_the_vulnerable_model_breaks_and_the_guarded_twin_holds():
    v = _run("ledger-desync")
    g = _run("ledger-desync-guarded")

    assert v.failures, "the modelled attack must be findable"
    assert all(f.reachable_by_attacker for f in v.failures)
    broken = {f.inv_id for f in v.failures}
    assert "aggregate-deposits-equal-ledger" in broken
    assert "interest-rate-within-cap" in broken
    assert g.failures == [], "the guarded control must hold every invariant"


def test_the_full_incident_sequence_is_reachable_by_hand():
    """Deposit, a small borrow, the unrecorded deposit, the withdrawal that
    collapses the total, then the borrow against the inflated valuation."""
    t = LedgerDesync()
    st = t.reset()

    t.step(st, "deposit", "attacker", {"amount": 100})
    t.step(st, "borrow", "attacker", {"amount": 10})
    t.step(st, "failed_deposit", "attacker", {"amount": 100})
    t.step(st, "withdraw", "attacker", {"amount": 100})
    t.step(st, "borrow", "attacker", {"amount": 1_000_000})

    # The pool's recorded deposits collapsed while the sub-account kept its claim.
    assert st.deposits == 0
    assert st.user_deposit["attacker"] == 100
    # The rate derived from the collapsed total exploded past the cap.
    assert t._rate(st) > t.RATE_CAP
    # And the borrow is far past the collateral valued at the capped rate.
    assert st.borrowed > 100 * (1 + t.RATE_CAP)


def test_the_guarded_twin_rejects_the_same_sequence():
    t = GuardedLedgerDesync()
    st = t.reset()

    t.step(st, "deposit", "attacker", {"amount": 100})
    t.step(st, "borrow", "attacker", {"amount": 10})
    t.step(st, "failed_deposit", "attacker", {"amount": 100})
    t.step(st, "withdraw", "attacker", {"amount": 100})
    t.step(st, "borrow", "attacker", {"amount": 1_000_000})

    # The failed deposit changed nothing, the withdrawal behind the debt was
    # refused, and the large borrow was refused: both ledgers still agree.
    assert st.user_deposit["attacker"] == 100
    assert st.deposits == 100
    assert st.borrowed == 10
    assert t._rate(st) <= t.RATE_CAP
    for inv in t.invariants():
        assert inv.evaluate(st) is True, inv.inv_id


def test_the_guarded_twin_restores_atomic_updates_not_a_redesign():
    """The contrast isolates the defect: the same operations, different controls."""
    v, g = LedgerDesync(), GuardedLedgerDesync()
    vs, gs = v.reset(), g.reset()

    v.step(vs, "deposit", "attacker", {"amount": 100})
    g.step(gs, "deposit", "attacker", {"amount": 100})
    assert vs.deposits == gs.deposits == 100

    # The one operation the twin refuses to let diverge.
    v.step(vs, "failed_deposit", "attacker", {"amount": 100})
    g.step(gs, "failed_deposit", "attacker", {"amount": 100})
    assert vs.user_deposit["attacker"] != vs.deposits      # vulnerable diverges
    assert gs.user_deposit["attacker"] == gs.deposits      # guarded does not


# --------------------------------------------------------------------------- #
# The catalogue, the coverage ledger and the doctrine name the same model
# --------------------------------------------------------------------------- #

def test_the_incident_entry_names_a_registered_model_and_replays():
    entry = find_incident("evaa-2026-ledger-desync")
    assert entry is not None
    assert entry.category == "accounting-manipulation"
    assert entry.target == "ledger-desync" and entry.guarded == "ledger-desync-guarded"

    v = _run(entry.target)
    g = _run(entry.guarded)
    assert v.failures and g.failures == [], "the catalogue entry must actually replay"


def test_the_catalogue_still_covers_every_category():
    # The incidents suite owns the full gate; this pins the EVAA entry's presence.
    assert any(i.id == "evaa-2026-ledger-desync" for i in INCIDENTS)


def test_coverage_ledger_maps_the_class_to_a_modelled_category():
    row = [c for c in coverage_report() if c.category == "accounting-manipulation"][0]
    assert row.coverage.value == "modelled"
    assert any("ledger-desync" in str(t) for t in row.targets)


def test_the_doctrine_carries_the_class_and_its_four_questions():
    assert "same quantity kept twice" in LEDGER_DESYNC_DOCTRINE
    assert [k for k, _ in LEDGER_DESYNC_QUESTIONS] == [
        "pair", "atomicity", "derivation", "bound"]
    assert doctrine_dict()["ledger_desync_doctrine"] == LEDGER_DESYNC_DOCTRINE
    assert "aggregate update that clamps" in doctrine_prompt_block()


# --------------------------------------------------------------------------- #
# The source rules: the shape fires, the guarded twin is clean
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("vulnerable,guarded,rule", [
    (
        "totalDebt = totalDebt > amount ? totalDebt - amount : 0;\n",
        "if (totalDebt < amount) revert AccountingMismatch();\n"
        "totalDebt -= amount;\n",
        "sol-silent-aggregate-update",
    ),
    (
        "interestRate = RATE_BASE * totalBorrows / totalDeposits;\n",
        "interestRate = Math.min(RATE_BASE * totalBorrows / totalDeposits, MAX_RATE);\n",
        "sol-uncapped-utilisation-rate",
    ),
])
def test_the_rule_fires_on_the_shape_and_not_on_the_guarded_twin(vulnerable, guarded, rule):
    fired = {f.rule for f in scan_text(vulnerable, "pool.sol", "Solidity")}
    assert rule in fired, f"{rule} did not fire; got {sorted(fired)}"
    clean = {f.rule for f in scan_text(guarded, "pool.sol", "Solidity")}
    assert rule not in clean, f"{rule} fired on the guarded twin"


def test_the_bounded_certifier_breaks_every_invariant_and_the_twin_is_clean():
    """The exhaustive certifier finds the class; the guarded twin holds.

    A fuzz run is "not found within budget". This is the certificate: every
    sequence of length <= 3 over the declared alphabet was enumerated, so the
    negative for the twin is a statement about the model and its bound.
    """
    from blackheart.assurance import CertifyConfig, certify

    cfg = CertifyConfig(max_depth=3, price_findings=False)
    vuln = certify(make_target("ledger-desync"), cfg)
    assert vuln.exhaustive and vuln.complete_to_depth == 3, vuln.verdict_line()
    broken = {v["invariant_id"] for v in vuln.violations
              if v["reachable_by_attacker"]}
    assert {"aggregate-deposits-equal-ledger", "borrow-within-true-collateral",
            "interest-rate-within-cap"} <= broken, broken
    lengths: dict[str, int] = {}
    for v in vuln.violations:
        if v["reachable_by_attacker"]:
            key, n = v["invariant_id"], v["length"]
            lengths[key] = min(lengths.get(key, n), n)
    # the asymmetry is one unprivileged call deep (a ledger credited where the
    # pool is not), while the exploitable escalation needs the multi-step build
    assert lengths["aggregate-deposits-equal-ledger"] == 1
    assert lengths["borrow-within-true-collateral"] > 1

    guard = certify(make_target("ledger-desync-guarded"), cfg)
    assert guard.exhaustive, guard.verdict_line()
    assert not guard.broke, guard.violations
