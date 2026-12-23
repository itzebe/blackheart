"""The algebraic synthesiser: a new bug class from the target's own arithmetic.

The seven fixed relation families (conservation, supply, ordering, monotone,
invariance, nonneg, liveness) are a catalogue. This derives a *linear* invariant
the code relies on -- ``total == pending + settled`` -- a class no family names,
then the bounded search breaks it on the vulnerable twin while the guarded twin
holds. A relation is a lead about the model, never a finding.
"""

from __future__ import annotations

from blackheart.ingest.source_model import derive_model_target
from blackheart.relations.algebra import derive_algebraic_relations
from blackheart.relations.discover import discover
from blackheart.research.campaign import run_campaign

VULN = "tests/fixtures/algebraic_linear/VulnerableSplit.sol"
GUARD = "tests/fixtures/algebraic_linear/GuardedSplit.sol"


def test_the_linear_invariant_is_derived_from_the_targets_own_arithmetic():
    model = derive_model_target(VULN, contract="VulnerableSplit")
    relations, _note = derive_algebraic_relations(model.target)
    # The real sum is derived, and only the real sum: the ranking keeps one
    # relation per triple, so zero-state coincidences do not flood the result.
    assert any(r.rel_id == "linear:VulnerableSplit.pending"
                         "+VulnerableSplit.settled==VulnerableSplit.total"
               for r in relations), [r.rel_id for r in relations]
    assert len(relations) == 1


def test_the_linear_invariant_breaks_on_the_vulnerable_and_holds_on_the_guarded():
    mv = derive_model_target(VULN, contract="VulnerableSplit")
    rels_v, _ = derive_algebraic_relations(mv.target)
    rv = discover(mv.target, relations=rels_v, max_depth=3, max_states=20_000)
    assert any(v.status == "CANDIDATE" for v in rv.verdicts), \
        [v.status for v in rv.verdicts]

    mg = derive_model_target(GUARD, contract="GuardedSplit")
    rels_g, _ = derive_algebraic_relations(mg.target)
    rg = discover(mg.target, relations=rels_g, max_depth=3, max_states=20_000)
    assert all(v.status != "CANDIDATE" for v in rg.verdicts), \
        [v.status for v in rg.verdicts]


def test_the_campaign_formulates_the_new_class_end_to_end():
    result = run_campaign(VULN, contract="VulnerableSplit", control=GUARD,
                          depth=3, budget=20_000, persist=False)
    assert result.status == "FALSIFIED"
    assert result.algebraic["status"] == "BROKEN"
    found = [h for h in result.hypotheses if h.engine == "relations.algebraic"]
    assert len(found) == 1
    outcome = found[0]
    assert outcome.verdict == "FALSIFIED"
    assert outcome.control == "CONFIRMED_BY_CONTROL"
    assert outcome.novelty == "unresolved"  # no corpus supplied -> never "novel"
    ops = [op for op, _actor in outcome.sequence]
    assert any("offer" in op for op in ops) and any("claim" in op for op in ops)


def test_the_guarded_twin_is_not_a_finding():
    result = run_campaign(GUARD, contract="GuardedSplit", control=GUARD,
                          depth=3, budget=20_000, persist=False)
    assert result.algebraic["status"] == "HOLDS"
    assert result.findings == []


POOL = "tests/fixtures/algebraic_product/VulnerablePool.sol"
POOL_GUARD = "tests/fixtures/algebraic_product/GuardedPool.sol"


def test_the_constant_product_is_derived_from_the_targets_arithmetic():
    """An AMM's `x*y == k` -- a non-linear class no fixed family names."""
    model = derive_model_target(POOL, contract="VulnerablePool")
    relations, _ = derive_algebraic_relations(model.target)
    ids = [r.rel_id for r in relations]
    assert any(r.rel_id.startswith("product:")
               and "reserveA" in r.rel_id and "reserveB" in r.rel_id
               for r in relations), ids
    # factors commute: exactly one product, not the operand-swapped duplicate
    assert sum(1 for r in relations if r.rel_id.startswith("product:")) == 1, ids


def test_the_constant_product_breaks_on_the_vulnerable_and_holds_on_the_guarded():
    mv = derive_model_target(POOL, contract="VulnerablePool")
    rels_v, _ = derive_algebraic_relations(mv.target)
    rv = discover(mv.target, relations=rels_v, max_depth=4, max_states=40_000)
    assert any(v.status == "CANDIDATE" for v in rv.verdicts), \
        [v.status for v in rv.verdicts]

    mg = derive_model_target(POOL_GUARD, contract="GuardedPool")
    rels_g, _ = derive_algebraic_relations(mg.target)
    rg = discover(mg.target, relations=rels_g, max_depth=4, max_states=40_000)
    assert all(v.status != "CANDIDATE" for v in rg.verdicts), \
        [v.status for v in rg.verdicts]


def test_the_campaign_formulates_the_constant_product_class_end_to_end():
    result = run_campaign(POOL, contract="VulnerablePool", control=POOL_GUARD,
                          depth=4, budget=60_000, persist=False)
    assert result.algebraic["status"] == "BROKEN"
    found = [h for h in result.hypotheses if h.engine == "relations.algebraic"]
    assert found
    assert all(h.control == "CONFIRMED_BY_CONTROL" for h in found)
    # the guarded twin is not a finding
    guarded = run_campaign(POOL_GUARD, contract="GuardedPool", control=POOL_GUARD,
                           depth=4, budget=60_000, persist=False)
    assert guarded.algebraic["status"] == "HOLDS"


CROSS = "tests/fixtures/algebraic_cross/VulnerableCross.sol"
CROSS_GUARD = "tests/fixtures/algebraic_cross/GuardedCross.sol"


def test_a_one_to_one_ratio_implied_by_a_sum_is_not_proposed():
    """`total == pending` is `pending + settled == total` with settled zero, so
    the ratio is not re-proposed; the linear alone is kept (the split fixture)."""
    model = derive_model_target(VULN, contract="VulnerableSplit")
    relations, _ = derive_algebraic_relations(model.target)
    assert not any(r.kind == "ratio" for r in relations), [r.rel_id for r in relations]
    assert any(r.kind == "linear" for r in relations)


def test_the_cross_product_is_derived_from_the_targets_arithmetic():
    """A cross-product `a*b == c*d` -- a higher-degree class -- is derived."""
    model = derive_model_target(CROSS, contract="VulnerableCross")
    relations, _ = derive_algebraic_relations(model.target)
    assert any(r.kind == "cross" for r in relations), [r.rel_id for r in relations]


def test_the_cross_product_breaks_on_the_vulnerable_and_holds_on_the_guarded():
    mv = derive_model_target(CROSS, contract="VulnerableCross")
    rels_v, _ = derive_algebraic_relations(mv.target)
    rv = discover(mv.target, relations=rels_v, max_depth=4, max_states=40_000)
    assert any(v.status == "CANDIDATE" and v.relation.kind == "cross"
               for v in rv.verdicts), [(v.status, v.relation.kind) for v in rv.verdicts]

    mg = derive_model_target(CROSS_GUARD, contract="GuardedCross")
    rels_g, _ = derive_algebraic_relations(mg.target)
    rg = discover(mg.target, relations=rels_g, max_depth=4, max_states=40_000)
    assert all(v.status != "CANDIDATE" for v in rg.verdicts), \
        [v.status for v in rg.verdicts]


def test_the_campaign_formulates_the_cross_product_class_end_to_end():
    result = run_campaign(CROSS, contract="VulnerableCross", control=CROSS_GUARD,
                          depth=4, budget=60_000, persist=False)
    assert result.algebraic["status"] == "BROKEN"
    found = [h for h in result.hypotheses if h.engine == "relations.algebraic"]
    assert any("cross" in h.component for h in found), [h.component for h in found]
    assert all(h.control == "CONFIRMED_BY_CONTROL" for h in found)


TRIPLE = "tests/fixtures/algebraic_triple/VulnerableTriple.sol"
TRIPLE_GUARD = "tests/fixtures/algebraic_triple/GuardedTriple.sol"


def test_the_triple_product_is_derived_and_supersedes_the_coincidental_cross():
    """A degree-3 `x*y*z == k` is derived, and the coincidental `x*y == k*z` cross it
    would otherwise propose is superseded (a three-token pool, not a two-token one)."""
    model = derive_model_target(TRIPLE, contract="VulnerableTriple")
    relations, _ = derive_algebraic_relations(model.target)
    assert any(r.kind == "triple" for r in relations), [r.rel_id for r in relations]
    assert not any(r.kind == "cross" for r in relations), [r.rel_id for r in relations]


def test_the_triple_product_breaks_on_the_vulnerable_and_holds_on_the_guarded():
    mv = derive_model_target(TRIPLE, contract="VulnerableTriple")
    rels_v, _ = derive_algebraic_relations(mv.target)
    rv = discover(mv.target, relations=rels_v, max_depth=4, max_states=40_000)
    assert any(v.status == "CANDIDATE" and v.relation.kind == "triple"
               for v in rv.verdicts), [(v.status, v.relation.kind) for v in rv.verdicts]

    mg = derive_model_target(TRIPLE_GUARD, contract="GuardedTriple")
    rels_g, _ = derive_algebraic_relations(mg.target)
    rg = discover(mg.target, relations=rels_g, max_depth=4, max_states=40_000)
    assert all(v.status != "CANDIDATE" for v in rg.verdicts), \
        [v.status for v in rg.verdicts]


def test_the_campaign_formulates_the_triple_product_class_end_to_end():
    result = run_campaign(TRIPLE, contract="VulnerableTriple", control=TRIPLE_GUARD,
                          depth=4, budget=60_000, persist=False)
    assert result.algebraic["status"] == "BROKEN"
    found = [h for h in result.hypotheses if h.engine == "relations.algebraic"]
    assert any("triple" in h.component for h in found), [h.component for h in found]
    assert all(h.control == "CONFIRMED_BY_CONTROL" for h in found)


WEIGHTED = "tests/fixtures/algebraic_weighted/VulnerableWeighted.sol"
WEIGHTED_GUARD = "tests/fixtures/algebraic_weighted/GuardedWeighted.sol"


def test_the_weighted_power_is_derived_and_supersedes_the_product():
    """A Balancer `x*x*y == k` is derived as exactly one power (not its mirror), and
    the coincidental `x*y == k` product it would otherwise propose is superseded."""
    model = derive_model_target(WEIGHTED, contract="VulnerableWeighted")
    relations, _ = derive_algebraic_relations(model.target)
    powers = [r for r in relations if r.kind == "power"]
    assert len(powers) == 1, [r.rel_id for r in relations]
    assert not any(r.kind in ("product", "cross") for r in relations), \
        [r.rel_id for r in relations]


def test_the_weighted_power_breaks_on_the_vulnerable_and_holds_on_the_guarded():
    mv = derive_model_target(WEIGHTED, contract="VulnerableWeighted")
    rels_v, _ = derive_algebraic_relations(mv.target)
    rv = discover(mv.target, relations=rels_v, max_depth=4, max_states=40_000)
    assert any(v.status == "CANDIDATE" and v.relation.kind == "power"
               for v in rv.verdicts), [(v.status, v.relation.kind) for v in rv.verdicts]

    mg = derive_model_target(WEIGHTED_GUARD, contract="GuardedWeighted")
    rels_g, _ = derive_algebraic_relations(mg.target)
    rg = discover(mg.target, relations=rels_g, max_depth=4, max_states=40_000)
    assert all(v.status != "CANDIDATE" for v in rg.verdicts), \
        [v.status for v in rg.verdicts]


def test_the_campaign_formulates_the_weighted_power_class_end_to_end():
    result = run_campaign(WEIGHTED, contract="VulnerableWeighted",
                          control=WEIGHTED_GUARD, depth=4, budget=60_000, persist=False)
    assert result.algebraic["status"] == "BROKEN"
    found = [h for h in result.hypotheses if h.engine == "relations.algebraic"]
    assert any("power" in h.component for h in found), [h.component for h in found]
    assert all(h.control == "CONFIRMED_BY_CONTROL" for h in found)
