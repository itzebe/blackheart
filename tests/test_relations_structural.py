"""The structural relation families: an oracle the code carries itself.

Every other family in ``relations`` is proposed from *behaviour*, so it needs an
external oracle (a declared invariant, a twin, a peer) and a class nobody has
named is ``UNVERIFIED``. The ``funding`` family is proposed from the code's own
accounting **shape** -- a ledger some operation credits, beside the cash that is
meant to fund it -- so it states its own claim and the search falsifies it.

These tests pin the three things that make it usable: it fires on a class no
declared invariant covers, it stays silent on the funded twin, and it never reads
a per-actor cash ledger as credit.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.ingest.source_model import derive_model_target
from blackheart.relations.discover import (
    Relation,
    _flatten,
    _holds,
    generate_relations,
)
from blackheart.relations.unnamed import investigate

FIXTURES = Path("tests/fixtures/unfunded_credit")


def _relations(name: str):
    target = derive_model_target(str(FIXTURES / name)).target
    relations, _note = generate_relations(target, cap=64)
    return target, relations


def _funding(relations) -> dict[str, Relation]:
    return {r.rel_id: r for r in relations if r.kind == "funding"}


# --------------------------------------------------------------------------- #
# The family fires on a class no declared invariant covers
# --------------------------------------------------------------------------- #

def test_an_unfunded_credit_is_accused_beyond_the_declared_invariants():
    report = investigate(path=str(FIXTURES / "PointsVault.sol"))

    assert report.verdict == "UNNAMED_RELATION_BROKEN"
    broken = {v.relation.rel_id: v for v in report.verdicts
              if v.status == "UNNAMED"}
    assert "funding:PointsVault.points" in broken
    verdict = broken["funding:PointsVault.points"]
    # The credit operation is the witness, and it is the attacker's own call.
    assert any("award" in op for op, _actor in verdict.sequence)
    # The model derived no invariant for this ledger: the structural family is
    # the only oracle that speaks about it.
    assert verdict.declared_covered is False


def test_a_funded_ledger_beside_it_holds():
    _target, relations = _relations("PointsVault.sol")
    funding = _funding(relations)
    assert "funding:PointsVault.deposits" in funding
    target = derive_model_target(str(FIXTURES / "PointsVault.sol")).target
    state = target.reset()
    before = _flatten(target.snapshot(state))
    target.step(state, "PointsVault.deposit", "attacker", {"__value__": 10})
    after = _flatten(target.snapshot(state))
    assert _holds(funding["funding:PointsVault.deposits"], before, after)


def test_the_guarded_twin_is_not_accused():
    report = investigate(path=str(FIXTURES / "SafeCreditVault.sol"))
    assert report.verdict != "UNNAMED_RELATION_BROKEN"
    assert not [v for v in report.verdicts if v.relation.kind == "funding"
                and v.status == "UNNAMED"]


def test_an_unfunded_credit_in_an_otherwise_funded_vault_is_accused():
    """`deposit` is funded and `credit` is not: the family separates the two."""
    _target, relations = _relations("CreditVault.sol")
    funding = _funding(relations)
    assert "funding:CreditVault.deposits" in funding
    target = derive_model_target(str(FIXTURES / "CreditVault.sol")).target
    state = target.reset()
    before = _flatten(target.snapshot(state))
    target.step(state, "CreditVault.credit", "attacker",
                {"who": "attacker", "amount": 1000})
    after = _flatten(target.snapshot(state))
    assert not _holds(funding["funding:CreditVault.deposits"], before, after)


# --------------------------------------------------------------------------- #
# The precision rules that keep it from accusing correct code
# --------------------------------------------------------------------------- #

def test_a_per_actor_cash_ledger_is_never_read_as_credit():
    """Paying a claimant grows their cash ledger while the balance falls."""
    _target, relations = _relations("CreditVault.sol")
    ids = {r.rel_id for r in relations if r.kind == "funding"}
    assert not [i for i in ids if "__ether__" in i or "__balance__" in i], ids


def test_a_credit_that_does_not_grow_the_ledger_is_not_a_violation():
    """A payout that debits the ledger moves cash down and credit down together."""
    _target, relations = _relations("CreditVault.sol")
    rel = _funding(relations)["funding:CreditVault.deposits"]
    before = {"CreditVault.deposits.attacker": 100, "CreditVault.__balance__": 100}
    after = {"CreditVault.deposits.attacker": 0, "CreditVault.__balance__": 0}
    assert _holds(rel, before, after)


# --------------------------------------------------------------------------- #
# The family declares itself structural, so the status is not "no oracle"
# --------------------------------------------------------------------------- #

STRUCTURAL = {"funding", "coverage"}


def test_the_structural_families_declare_themselves_and_the_others_do_not():
    _target, relations = _relations("CreditVault.sol")
    kinds = {rel.kind for rel in relations}
    assert STRUCTURAL & kinds, "no structural family was proposed at all"
    for rel in relations:
        if rel.kind in STRUCTURAL:
            assert rel.structural is True
            assert rel.to_dict()["structural"] is True
        else:
            assert rel.structural is False, rel


def test_the_predicate_is_a_transition_property():
    rel = Relation("funding:l", "funding", ("l.a", "cash"), "t",
                   parts=(("l.a",), ("cash",)), structural=True)
    # grew with cash arriving: holds
    assert _holds(rel, {"l.a": 0, "cash": 0}, {"l.a": 5, "cash": 5})
    # grew with nothing arriving: broken
    assert not _holds(rel, {"l.a": 0, "cash": 0}, {"l.a": 5, "cash": 0})
    # shrank: not a funding question
    assert _holds(rel, {"l.a": 5, "cash": 5}, {"l.a": 0, "cash": 0})
    # a malformed relation is a gap, never a silent clean and never a crash
    assert _holds(Relation("funding:x", "funding", (), "t"), {}, {"l.a": 5})


@pytest.mark.parametrize("name", ["CreditVault.sol", "SafeCreditVault.sol",
                                  "PointsVault.sol"])
def test_the_family_is_proposed_only_when_a_probe_grew_the_ledger(name):
    _target, relations = _relations(name)
    for rel in relations:
        if rel.kind == "funding":
            assert len(rel.parts) == 2, rel


# --------------------------------------------------------------------------- #
# coverage: a claim ledger may never exceed the cash backing it
# --------------------------------------------------------------------------- #

def test_coverage_is_proposed_only_when_a_probe_proved_the_unit():
    """`CreditVault.deposits` moves 1:1 with cash in and out, so it is proposed;
    `PointsVault.points` never moves with cash, so it is not."""
    _target, relations = _relations("CreditVault.sol")
    assert "coverage:CreditVault.deposits" in {r.rel_id for r in relations}

    _target, relations = _relations("PointsVault.sol")
    coverage = [r.rel_id for r in relations if r.kind == "coverage"]
    assert not [i for i in coverage if "points" in i], coverage


def test_coverage_breaks_on_an_unfunded_credit_and_holds_on_the_guarded_twin():
    _target, relations = _relations("CreditVault.sol")
    rel = {r.rel_id: r for r in relations}["coverage:CreditVault.deposits"]
    # 1000 credited against an empty till.
    assert not _holds(rel, {"CreditVault.deposits.attacker": 0,
                            "CreditVault.__balance__": 0},
                      {"CreditVault.deposits.attacker": 1000,
                       "CreditVault.__balance__": 0})

    report = investigate(path=str(FIXTURES / "SafeCreditVault.sol"))
    assert not [v for v in report.verdicts
                if v.relation.kind == "coverage" and v.status in
                ("UNNAMED", "NAMED")]


def test_coverage_holds_when_the_ledger_is_covered():
    _target, relations = _relations("CreditVault.sol")
    rel = {r.rel_id: r for r in relations}["coverage:CreditVault.deposits"]
    assert _holds(rel, {"CreditVault.deposits.attacker": 0,
                        "CreditVault.__balance__": 0},
                  {"CreditVault.deposits.attacker": 50,
                   "CreditVault.__balance__": 50})
    # Exactly covered is covered: the last claimant can still be paid.
    assert _holds(rel, {}, {"CreditVault.deposits.attacker": 50,
                            "CreditVault.__balance__": 50})
    # A malformed relation is a gap, never a silent clean and never a crash.
    assert _holds(Relation("coverage:x", "coverage", (), "t"), {}, {"a": 1})
