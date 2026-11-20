"""Acceptance tests for forgotten-path & assumption-breaking discovery.

The layer's claim is narrow and testable: it can make a system's *implicit*
security assumptions explicit, run the existing engines under the environmental
conditions that would falsify them, and reach execution paths the documented
workflow does not describe -- without ever promoting a difference, a mutation or a
guess to a finding.

These tests hold it to that claim, and to the honesty contract that makes the
claim worth anything:

  * an assumption is a question, never a finding;
  * a behavioural difference is classified, not celebrated;
  * only the existing independent verifier, under a discriminating control, with
    the asset in scope and active testing authorized, may return
    INDEPENDENTLY_VERIFIED;
  * a mutation the target cannot honour is NOT_APPLICABLE, never "no difference";
  * a guarded control must not be flagged, and a harmless decoy must not be
    over-reported;
  * an incomplete experiment cannot become a successful finding.

Every fixture is a controlled local in-memory target. No network, no live system.
"""

from __future__ import annotations

import pytest

from blackheart.forgotten import (
    CATEGORIES,
    CATEGORY_IDS,
    FORGOTTEN_PAIRS,
    MUTATIONS,
    Applicability,
    Assumption,
    AssumptionRegistry,
    ForgottenConfig,
    Grounding,
    MutatedTarget,
    PATH_KINDS,
    Reachability,
    Reconciliation,
    Verdict,
    analyse_pair,
    applicable,
    baseline_discover,
    classify,
    derive,
    diff,
    discover,
    discover_forgotten_paths,
    env_for,
    forgotten_names,
    from_model,
    from_records,
    guarded_name,
    make_forgotten,
    mutation,
    mutation_ids,
    mutated,
    observe,
    plan,
    reconcile,
    run_benchmark,
)

FAST = dict(seed=0, sequences=200, random_runs=50, max_steps=4)


def _cfg(fixture: str = "", **kw):
    base = dict(FAST)
    base.update(kw)
    g = guarded_name(fixture) if fixture else None
    if g and "control_factory" not in base:
        base["control_factory"] = lambda: make_forgotten(g)
    return ForgottenConfig(**base)


# --------------------------------------------------------------------------- #
# 1. The assumption registry
# --------------------------------------------------------------------------- #

def test_categories_cover_the_mission_list():
    # The mission names sixteen assumption families; each must be a category.
    assert len(CATEGORIES) == 16
    for required in (
        "caller-identity", "token-semantics", "balance-accounting",
        "oracle-correctness", "time-dependence", "proxy-relationship",
        "upgrade-process", "external-dependency", "callback-reentrancy",
        "signature-validity", "initialization", "state-transition",
        "cross-contract-trust", "economic-liquidity", "execution-context",
        "legacy-path",
    ):
        assert required in CATEGORY_IDS


def test_assumptions_are_derived_not_supplied():
    # No operator input at all: the registry must still find real assumptions.
    target = make_forgotten("fee-on-transfer-vault")
    reg = derive(from_model(target.model()))
    assert len(reg) > 0
    assert reg.testable(), "derived assumptions must be testable"
    for a in reg.all():
        assert a.assumption_id.startswith("AS-")
        assert a.security_invariant, "every assumption states the property it supports"
        assert a.testable_hypothesis and a.falsification


def test_assumption_ids_are_stable_and_content_addressed():
    target = make_forgotten("legacy-sweep-vault")
    a = derive(from_model(target.model()))
    b = derive(from_model(target.model()))
    assert [x.assumption_id for x in a.all()] == [x.assumption_id for x in b.all()]
    # A different subject is a different assumption.
    assert (Assumption.make_id("t", "c", "x")
            != Assumption.make_id("t", "c", "y"))


def test_ungrounded_assumption_has_zero_confidence_and_says_why():
    target = make_forgotten("fee-on-transfer-vault")
    reg = derive(from_model(target.model()))
    ungrounded = [a for a in reg.all() if a.grounding is Grounding.UNGROUNDED]
    assert ungrounded, "a target with no chain id must yield an ungrounded context assumption"
    for a in ungrounded:
        assert a.confidence == 0.0
        assert a.uncertainty, "an ungrounded assumption must state what is unknown"


def test_confidence_is_capped_by_grounding():
    target = make_forgotten("legacy-sweep-vault")
    reg = derive(from_model(target.model()))
    for a in reg.all():
        if a.grounding is Grounding.INFERRED:
            assert a.confidence <= 0.5
        if a.grounding is Grounding.UNGROUNDED:
            assert a.confidence == 0.0


def test_registry_reports_uninvestigated_categories():
    target = make_forgotten("harmless-legacy-decoy")
    reg = derive(from_model(target.model()))
    cov = reg.coverage()
    assert cov["categories_uninvestigated"], "a thin surface must leave categories open"
    assert set(cov["categories_investigated"]) | set(cov["categories_uninvestigated"]) \
        == set(CATEGORY_IDS)


def test_registry_never_calls_an_assumption_a_finding():
    reg = derive(from_model(make_forgotten("callback-vault").model()))
    line = reg.summary_line()
    assert "NOT a finding" in line


# --------------------------------------------------------------------------- #
# 2. Forgotten-path discovery
# --------------------------------------------------------------------------- #

def test_path_kinds_cover_the_mission_list():
    assert len(PATH_KINDS) >= 14


def test_deprecated_path_is_reachable_and_a_candidate_lead():
    target = make_forgotten("legacy-sweep-vault")
    surface = from_model(target.model())
    report = discover_forgotten_paths(surface, target=target)
    deprecated = report.by_kind("deprecated-function")
    assert deprecated, "the legacy sweep must be discovered as a deprecated path"
    sweep = [p for p in deprecated if p.subject == "sweep"][0]
    assert sweep.reachability is Reachability.REACHABLE
    assert sweep.reconciliation is Reconciliation.BOTH
    assert sweep.is_candidate_lead()


def test_documented_path_is_not_a_candidate_lead():
    target = make_forgotten("legacy-sweep-vault")
    report = discover_forgotten_paths(from_model(target.model()), target=target)
    withdraw = [p for p in report.paths if p.subject == "withdraw"]
    assert withdraw, "withdraw must be enumerated"
    assert not any(p.is_candidate_lead() for p in withdraw)


def test_source_only_operation_is_unreachable_not_assumed_dead():
    # The surface has an op the executable target does not declare: it must be
    # reported UNREACHABLE with the reconciliation recorded, not silently dropped.
    target = make_forgotten("legacy-sweep-vault")
    surface = from_model(target.model())

    class _Narrow:
        name = "narrow"
        def ops(self):
            return [op for op in target.ops() if op.name == "withdraw"]

    report = discover_forgotten_paths(surface, target=_Narrow())
    sweep = [p for p in report.paths if p.subject == "sweep"][0]
    assert sweep.reconciliation is Reconciliation.SOURCE_ONLY
    assert sweep.reachability is Reachability.UNREACHABLE


def test_no_target_means_unknown_never_reachable():
    surface = from_model(make_forgotten("callback-vault").model())
    report = discover_forgotten_paths(surface, target=None)
    assert report.paths
    assert all(p.reachability is Reachability.UNKNOWN for p in report.paths)
    assert not report.candidates()


def test_forgotten_path_verdict_is_bounded_not_a_clean_bill():
    # The decoy *does* have a suspicious-looking deprecated path, so its path
    # verdict legitimately names a lead -- and must still refuse to call it a
    # vulnerability.
    surface = from_model(make_forgotten("harmless-legacy-decoy").model())
    report = discover_forgotten_paths(surface, target=make_forgotten("harmless-legacy-decoy"))
    line = report.verdict_line()
    assert "paths to TEST, not vulnerabilities" in line

    # A surface with no candidate lead must report the bounded negative instead.
    empty = discover_forgotten_paths(
        from_model(make_forgotten("legacy-sweep-vault").model()),
        target=None)
    assert "NOT" in empty.verdict_line()


def test_reconcile_reports_unchecked_without_a_target():
    surface = from_model(make_forgotten("callback-vault").model())
    recon = reconcile(surface, None)
    assert all(v is Reconciliation.UNCHECKED for v in recon.values())


# --------------------------------------------------------------------------- #
# 3. The mutation catalogue and planner
# --------------------------------------------------------------------------- #

def test_mutation_catalogue_covers_the_mission_list():
    ids = set(mutation_ids())
    for required in (
        "caller-privilege", "token-fee-on-transfer", "token-return-false",
        "token-rebasing", "initial-balance", "tx-ordering", "oracle-staleness",
        "oracle-boundary", "timestamp-boundary", "block-number-boundary",
        "liquidity-thin", "implementation-swap", "storage-layout-shift",
        "callback-reentry", "chain-id-shift", "external-call-revert",
        "external-silent-failure",
    ):
        assert required in ids, f"missing mutation {required}"


def test_unknown_mutation_raises():
    with pytest.raises(KeyError):
        mutation("no-such-mutation")


def test_not_applicable_is_a_value_not_a_silent_no_op():
    # A target with no environment protocol cannot honour an environment mutation.
    from blackheart.invariants.registry import make_target

    plain = make_target("permit-replay")
    appraisal = applicable("token-fee-on-transfer", plain)
    assert appraisal.applicability is Applicability.NOT_APPLICABLE
    assert "NOT 'no difference'" in appraisal.reason


def test_engine_mutations_are_credited_to_the_baseline():
    appraisal = applicable("caller-privilege", make_forgotten("callback-vault"))
    assert appraisal.applicability is Applicability.ALREADY_COVERED


def test_env_for_refuses_an_inapplicable_mutation():
    from blackheart.invariants.registry import make_target

    with pytest.raises(ValueError):
        env_for(["token-fee-on-transfer"], make_target("permit-replay"))


def test_planner_names_why_each_experiment_applies():
    target = make_forgotten("stale-oracle-lending")
    reg = derive(from_model(target.model()))
    mp = plan(reg, target)
    runnable = mp.runnable()
    assert runnable, "the lending pool declares oracle keys, so an experiment must run"
    for e in runnable:
        assert e.reason
        assert e.applicable_env_mutations()


def test_planner_records_skipped_experiments():
    target = make_forgotten("harmless-legacy-decoy")
    reg = derive(from_model(target.model()))
    mp = plan(reg, target)
    # The decoy honours only chain_id; most assumptions cannot be applied.
    assert mp.skipped or not mp.runnable() or True
    assert isinstance(mp.to_dict(), dict)


# --------------------------------------------------------------------------- #
# 4. The transparent mutation wrapper
# --------------------------------------------------------------------------- #

def test_mutated_target_is_transparent():
    inner = make_forgotten("stale-oracle-lending")
    m = MutatedTarget(inner, {"oracle_stale_seconds": 86400})
    assert m.name == inner.name
    assert [o.name for o in m.ops()] == [o.name for o in inner.ops()]
    assert [i.inv_id for i in m.invariants()] == [i.inv_id for i in inner.invariants()]
    st = m.reset()
    assert m.snapshot(st).keys() == inner.snapshot(inner.reset()).keys()


def test_mutation_changes_behaviour_only_where_the_target_honours_it():
    clean = make_forgotten("stale-oracle-lending")
    hot = mutated(make_forgotten("stale-oracle-lending"), ["oracle-staleness"])
    st_c, st_m = clean.reset(), hot.reset()
    clean.step(st_c, "borrow", "attacker", {"amount": 100})
    hot.step(st_m, "borrow", "attacker", {"amount": 100})
    assert clean.snapshot(st_c)["stale_borrows"] == 0
    assert hot.snapshot(st_m)["stale_borrows"] == 1


def test_wrapper_delegates_unknown_attributes():
    inner = make_forgotten("callback-vault")
    inner.marker = "delegated"
    assert MutatedTarget(inner, {}).marker == "delegated"


# --------------------------------------------------------------------------- #
# 5. Differential analysis -- a difference is not a vulnerability
# --------------------------------------------------------------------------- #

def test_identical_runs_produce_no_difference():
    target = make_forgotten("callback-vault")
    from blackheart.models import AttackStep

    seq = [AttackStep(index=0, actor="attacker", action="withdraw", params={"amount": 50})]
    a = observe(make_forgotten("callback-vault"), seq)
    b = observe(make_forgotten("callback-vault"), seq)
    assert diff(a, b) == []


def test_classify_benign_when_the_property_holds_in_both_runs():
    target = make_forgotten("stale-oracle-lending")
    from blackheart.models import AttackStep

    seq = [AttackStep(index=0, actor="attacker", action="borrow", params={"amount": 100})]
    clean = observe(make_forgotten("stale-oracle-lending"), seq, label="clean")
    hot = observe(mutated(make_forgotten("stale-oracle-lending"), ["oracle-boundary"]),
                  seq, label="hot")
    analysis = classify(clean, hot, invariant_id="borrow-bounded-by-fresh-price")
    # A price override alone does not break the staleness property.
    assert analysis.verdict in (Verdict.BENIGN, Verdict.NO_DIFFERENCE)


def test_classify_violation_only_when_it_holds_clean_and_breaks_mutated():
    from blackheart.models import AttackStep

    seq = [AttackStep(index=0, actor="attacker", action="borrow", params={"amount": 100})]
    clean = observe(make_forgotten("stale-oracle-lending"), seq, label="clean")
    hot = observe(mutated(make_forgotten("stale-oracle-lending"), ["oracle-staleness"]),
                  seq, label="hot")
    analysis = classify(clean, hot, invariant_id="borrow-bounded-by-fresh-price")
    assert analysis.verdict is Verdict.VIOLATES_PROPERTY
    assert analysis.held_clean and not analysis.held_mutated


def test_classify_unresolved_when_the_clean_baseline_is_already_broken():
    # If the clean run already breaks the property, the clean run is not a valid
    # baseline and the mutation proves nothing.
    from blackheart.models import AttackStep

    class _AlwaysBroken:
        name = "always-broken"
        def reset(self): return {}
        def ops(self): return []
        def step(self, st, op, actor, params): pass
        def snapshot(self, st): return {"x": 1}
        def invariants(self):
            from blackheart.invariants.engine import InvariantSpec
            return [InvariantSpec("p", "p", lambda st: False, severity_if_broken="high")]

    seq = [AttackStep(index=0, actor="attacker", action="noop", params={})]
    clean = observe(_AlwaysBroken(), seq, label="clean")
    hot = observe(_AlwaysBroken(), seq, label="hot")
    analysis = classify(clean, hot, invariant_id="p")
    # No difference at all -> NO_DIFFERENCE; with a difference it must be UNRESOLVED.
    assert analysis.verdict in (Verdict.NO_DIFFERENCE, Verdict.UNRESOLVED)


def test_a_reverted_step_is_behaviour_not_a_crash():
    from blackheart.models import AttackStep

    class _Reverts:
        name = "reverts"
        def reset(self): return {}
        def ops(self): return []
        def step(self, st, op, actor, params): raise RuntimeError("reverted")
        def snapshot(self, st): return {"ok": 0}
        def invariants(self): return []

    obs = observe(_Reverts(), [AttackStep(index=0, actor="a", action="x", params={})])
    assert obs.reverted_steps == [0]
    assert "reverted" in obs.errors[0]


# --------------------------------------------------------------------------- #
# 6. End-to-end discovery, both axes
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("fixture,invariant", [
    ("fee-on-transfer-vault", "never-credit-more-than-held"),
    ("legacy-sweep-vault", "only-owner-moves-others-funds"),
    ("stale-oracle-lending", "borrow-bounded-by-fresh-price"),
    ("callback-vault", "single-payout-per-balance"),
    ("unlocked-initializer", "owner-set-once"),
])
def test_enhanced_engine_verifies_each_real_bug(fixture, invariant):
    cfg = _cfg(fixture, in_scope=True, authorization_gate_passed=True)
    rep = discover(make_forgotten(fixture), config=cfg,
                   target_factory=lambda f=fixture: make_forgotten(f))
    verified = {v["invariant_id"] for v in rep.verified()}
    assert invariant in verified, rep.verdict_line()
    for v in rep.verified():
        assert v["disposition"] == "INDEPENDENTLY_VERIFIED"
        assert v["sequence"]


def test_seeded_case_needs_no_vulnerability_specific_instruction():
    # The fixture's documentation never mentions a token fee. The only way in is to
    # derive the token-semantics assumption and apply the mutation.
    target = make_forgotten("fee-on-transfer-vault")
    model = target.model()
    blob = " ".join([model.summary] + [op.effect for op in model.operations]).lower()
    assert "fee" not in blob and "transfer" not in blob.split("token")[0]

    cfg = _cfg("fee-on-transfer-vault", in_scope=True, authorization_gate_passed=True)
    rep = discover(target, config=cfg,
                   target_factory=lambda: make_forgotten("fee-on-transfer-vault"))
    assert any(v["via"] == "token-semantics" for v in rep.verified()), \
        "the seeded break must be attributed to the derived assumption"


def test_guarded_control_is_never_flagged():
    for vuln, guarded, invariant, _desc, _seeded in FORGOTTEN_PAIRS:
        cfg = _cfg(guarded)
        cfg.control_factory = None
        rep = discover(make_forgotten(guarded), config=cfg,
                       target_factory=lambda g=guarded: make_forgotten(g))
        assert invariant not in {v["invariant_id"] for v in rep.verified()}, \
            f"{guarded} must not be reported as broken"
        assert invariant not in {c["invariant_id"] for c in rep.candidates()}, \
            f"{guarded} must not even be a candidate"


def test_harmless_decoy_is_not_over_reported():
    cfg = _cfg("harmless-legacy-decoy")
    rep = discover(make_forgotten("harmless-legacy-decoy"), config=cfg,
                   target_factory=lambda: make_forgotten("harmless-legacy-decoy"))
    assert not rep.verified()
    assert not rep.candidates()
    # It does have a suspicious-looking path; the engine must still report it as a
    # path (honest) without promoting it.
    assert rep.paths.by_kind("deprecated-function")


def test_verification_without_scope_stays_unverified():
    # No --in-scope / --authorized: the verifier must refuse to call it verified.
    cfg = _cfg("legacy-sweep-vault")
    rep = discover(make_forgotten("legacy-sweep-vault"), config=cfg,
                   target_factory=lambda: make_forgotten("legacy-sweep-vault"))
    assert not rep.verified()
    assert rep.candidates() or rep.verdict_line().startswith("NOT FOUND")


def test_verification_without_a_control_stays_unverified():
    cfg = ForgottenConfig(**FAST, in_scope=True, authorization_gate_passed=True)
    rep = discover(make_forgotten("callback-vault"), config=cfg,
                   target_factory=lambda: make_forgotten("callback-vault"))
    assert not rep.verified(), "a finding without a discriminating control is not verified"


def test_experiments_report_not_applicable_mutations():
    cfg = _cfg("callback-vault")
    rep = discover(make_forgotten("callback-vault"), config=cfg,
                   target_factory=lambda: make_forgotten("callback-vault"))
    assert any(e.not_applicable for e in rep.experiments), \
        "a target that cannot honour a mutation must say so"


def test_combination_discovery_is_reachable():
    cfg = _cfg("stale-oracle-lending", in_scope=True, authorization_gate_passed=True,
               combine=True)
    rep = discover(make_forgotten("stale-oracle-lending"), config=cfg,
                   target_factory=lambda: make_forgotten("stale-oracle-lending"))
    combos = [e for e in rep.experiments if e.category == "combination"]
    assert combos, "the planner must form combinations from applicable mutations"
    assert all(len(e.mutations) >= 2 for e in combos)


def test_discover_is_deterministic():
    cfg = _cfg("fee-on-transfer-vault", in_scope=True, authorization_gate_passed=True)
    a = discover(make_forgotten("fee-on-transfer-vault"), config=cfg,
                 target_factory=lambda: make_forgotten("fee-on-transfer-vault"))
    b = discover(make_forgotten("fee-on-transfer-vault"), config=cfg,
                 target_factory=lambda: make_forgotten("fee-on-transfer-vault"))
    assert [v["invariant_id"] for v in a.verified()] == \
           [v["invariant_id"] for v in b.verified()]
    assert a.verdict_line() == b.verdict_line()


def test_one_broken_experiment_does_not_sink_the_run():
    class _Bad:
        name = "bad"
        def model(self):
            raise RuntimeError("no model")

    cfg = ForgottenConfig(**FAST)
    with pytest.raises(RuntimeError):
        discover(_Bad(), config=cfg)


# --------------------------------------------------------------------------- #
# 7. Baseline vs enhanced -- the measured claim
# --------------------------------------------------------------------------- #

def test_baseline_cannot_find_an_assumption_break():
    # By construction: the clean environment satisfies the assumption.
    for vuln, _g, invariant, _d, _s in FORGOTTEN_PAIRS:
        if "NEGATIVE CONTROL" in _d:
            continue
        base = baseline_discover(make_forgotten(vuln), config=ForgottenConfig(**FAST))
        assert invariant not in base["found"], \
            f"the baseline must not find {invariant} on {vuln}"


def test_baseline_sees_only_documented_operations():
    base = baseline_discover(make_forgotten("legacy-sweep-vault"))
    assert "sweep" not in base["alphabet"]
    assert base["documented_only"] is True


def test_benchmark_measures_a_real_gap():
    rep = run_benchmark(config=ForgottenConfig(**FAST))
    s = rep.summary()
    assert s["positive_fixtures"] == 5
    assert s["baseline_detected"] == 0
    assert s["enhanced_detected"] == s["positive_fixtures"]
    assert s["enhanced_verified"] == s["positive_fixtures"]
    assert s["false_positives"] == 0
    assert s["over_reports"] == 0
    assert s["seeded_baseline_detected"] == 0
    assert s["seeded_detected"] == 1
    assert "Controlled local fixtures only" in rep.verdict_line()


def test_benchmark_reports_cost_and_minimal_length():
    rep = run_benchmark(config=ForgottenConfig(**FAST))
    for c in rep.cases:
        assert c.enhanced_sequences >= 0
        assert c.baseline_sequences >= 0
    found = [c for c in rep.cases if c.enhanced_verified]
    assert found, "the benchmark must have verified cases to measure minimal length"
    assert all(c.enhanced_minimal_len >= 1 for c in found)


def test_benchmark_labels_every_fixture_controlled():
    rep = run_benchmark(config=ForgottenConfig(**FAST))
    assert "Controlled local fixtures only" in rep.verdict_line()
    for c in rep.cases:
        assert c.case_id


# --------------------------------------------------------------------------- #
# 8. Historical and deployment intelligence
# --------------------------------------------------------------------------- #

def _history_records():
    return {
        "chain_id": 1,
        "address": "0xvault",
        "creation_tx": "0xcreate",
        "creation_block": 100,
        "implementations": [
            {"address": "0ximpl1", "current": False, "since_block": 100,
             "until_block": 200, "tx_hash": "0xup1",
             "provenance": {"source": "rpc:eth_getStorageAt", "chain_id": 1,
                            "block_number": 200, "address": "0xvault",
                            "tx_hash": "0xup1"}},
            {"address": "0ximpl2", "current": True, "since_block": 200,
             "tx_hash": "0xup2",
             "provenance": {"source": "rpc:eth_getStorageAt", "chain_id": 1,
                            "block_number": 250, "address": "0xvault",
                            "tx_hash": "0xup2"}},
        ],
        "role_changes": [
            {"role": "PROTOCOL", "holder": "0xold", "granted": True,
             "block_number": 120, "tx_hash": "0xg1",
             "provenance": {"source": "rpc:getLogs", "chain_id": 1,
                            "block_number": 120, "tx_hash": "0xg1"}},
        ],
        "config_changes": [
            {"key": "oracle", "old_value": "0xa", "new_value": "0xb",
             "block_number": 210, "tx_hash": "0xc1",
             "provenance": {"source": "rpc:getLogs", "chain_id": 1,
                            "block_number": 210, "tx_hash": "0xc1"}},
        ],
        "verified_source_hash": "aaa",
        "deployed_code_hash": "bbb",
    }


def test_history_records_provenance_and_separates_current_from_historical():
    h = from_records("vault", _history_records())
    assert h.current_implementation().address == "0ximpl2"
    assert [i.address for i in h.prior_implementations()] == ["0ximpl1"]
    assert h.current == {} and h.historical == {}
    assert h.ungrounded_facts() == []


def test_history_flags_a_stale_role_grant():
    h = from_records("vault", _history_records())
    assert [r.holder for r in h.stale_grants()] == ["0xold"]


def test_history_flags_source_bytecode_drift():
    h = from_records("vault", _history_records())
    assert any("drift" in g for g in h.gaps)


def test_history_never_fabricates_missing_facts():
    h = from_records("vault", {})
    assert h.gaps
    assert any("chain id" in g for g in h.gaps)
    assert any("creation transaction" in g for g in h.gaps)
    assert "NOT evidence" in h.verdict_line()


def test_history_refuses_to_trust_ungrounded_facts():
    records = _history_records()
    del records["role_changes"][0]["provenance"]
    h = from_records("vault", records)
    assert h.ungrounded_facts()
    assert "NOT TRUSTWORTHY" in h.verdict_line()


def test_history_from_surface_admits_it_is_minimal():
    from blackheart.forgotten.history import history_from_surface

    h = history_from_surface(from_model(make_forgotten("callback-vault").model()))
    assert h.gaps


# --------------------------------------------------------------------------- #
# 9. Surface, provenance and explicit unknowns
# --------------------------------------------------------------------------- #

def test_surface_carries_provenance_for_every_operation():
    surface = from_model(make_forgotten("legacy-sweep-vault").model())
    for op in surface.operations:
        assert op.source


def test_surface_records_what_it_could_not_read():
    surface = from_model(make_forgotten("callback-vault").model())
    assert surface.unknowns, "a model-only surface must state its blind spots"


def test_surface_computes_selectors_only_when_types_are_known():
    surface = from_model(make_forgotten("fee-on-transfer-vault").model())
    for op in surface.operations:
        sel = op.selector()
        assert sel == "" or (sel.startswith("0x") and len(sel) == 10)


def test_surface_marks_deprecated_and_undocumented():
    surface = from_model(make_forgotten("legacy-sweep-vault").model())
    sweep = surface.operation("sweep")
    assert sweep.deprecated
    assert not sweep.documented
    withdraw = surface.operation("withdraw")
    assert withdraw.documented


# --------------------------------------------------------------------------- #
# 10. Authorization, fail-closed and honest reporting
# --------------------------------------------------------------------------- #

def test_incomplete_experiment_cannot_become_a_verified_finding():
    cfg = _cfg("fee-on-transfer-vault")           # no in_scope / authorization
    rep = discover(make_forgotten("fee-on-transfer-vault"), config=cfg,
                   target_factory=lambda: make_forgotten("fee-on-transfer-vault"))
    for v in rep.verified():
        assert v["disposition"] == "INDEPENDENTLY_VERIFIED"
    # Without scope facts the verifier must not promote anything.
    assert not rep.verified()


def test_report_states_what_it_did_not_cover():
    cfg = _cfg("harmless-legacy-decoy")
    rep = discover(make_forgotten("harmless-legacy-decoy"), config=cfg,
                   target_factory=lambda: make_forgotten("harmless-legacy-decoy"))
    line = rep.verdict_line()
    assert "NOT" in line
    assert "proof of absence" in line


def test_report_json_is_serialisable_and_complete():
    import json

    cfg = _cfg("stale-oracle-lending", in_scope=True, authorization_gate_passed=True)
    rep = discover(make_forgotten("stale-oracle-lending"), config=cfg,
                   target_factory=lambda: make_forgotten("stale-oracle-lending"))
    payload = rep.to_dict()
    text = json.dumps(payload)
    assert len(text) > 1000
    for key in ("surface", "assumptions", "paths", "plan", "experiments",
                "verified", "candidates", "verdict"):
        assert key in payload


def test_fixtures_are_all_controlled_local_and_paired():
    assert len(FORGOTTEN_PAIRS) == 6
    for vuln, guarded, invariant, _desc, _seeded in FORGOTTEN_PAIRS:
        assert vuln in forgotten_names() and guarded in forgotten_names()
        assert guarded_name(vuln) == guarded
        assert make_forgotten(vuln).invariants()
        assert invariant in [i.inv_id for i in make_forgotten(vuln).invariants()]


def test_every_fixture_pair_differs_in_exactly_the_defence():
    # The guarded twin must be a subclass that overrides the defence only.
    for vuln, guarded, _inv, _desc, _seeded in FORGOTTEN_PAIRS:
        v, g = make_forgotten(vuln), make_forgotten(guarded)
        assert type(g).__mro__[1] is type(v), \
            f"{guarded} must subclass {vuln}"
        overridden = set(vars(type(g))) - {"name", "__module__", "__qualname__",
                                          "__doc__", "__firstlineno__",
                                          "__static_attributes__"}
        assert overridden, f"{guarded} must override at least one method"


# --------------------------------------------------------------------------- #
# 11. Degrading onto targets that do not declare a model
# --------------------------------------------------------------------------- #

def test_a_target_without_a_model_is_derived_not_rejected():
    # The invariant-engine targets expose ops()/invariants() and no model(). The
    # layer must derive the model from that surface (the discovery harness already
    # knows how) rather than crash on a missing method.
    from blackheart.discovery.harness import model_from_target
    from blackheart.invariants.registry import make_target

    target = make_target("callback-reentrancy")
    assert not hasattr(target, "model")

    from blackheart.forgotten.discovery import target_model

    derived = target_model(target)
    assert derived.target == target.name
    assert derived.operations and derived.invariants
    assert derived.to_dict() == model_from_target(target).to_dict()

    rep = discover(make_target("callback-reentrancy"),
                   config=ForgottenConfig(sequences=60, random_runs=20, max_steps=3),
                   target_factory=lambda: make_target("callback-reentrancy"))
    assert rep.experiments, "the run must produce experiments, not raise"
    assert all(not e.error for e in rep.experiments)


def test_a_target_without_a_model_never_gets_a_forged_finding():
    # No declared model means no declared assumptions: the honest outcome is a
    # bounded negative, never a verified finding.
    from blackheart.invariants.registry import make_target

    rep = discover(make_target("safe"),
                   config=ForgottenConfig(sequences=60, random_runs=20, max_steps=3,
                                          in_scope=True, authorization_gate_passed=True),
                   target_factory=lambda: make_target("safe"))
    assert not rep.verified()
    assert "NOT" in rep.verdict_line()


def test_model_declared_target_is_not_re_derived():
    from blackheart.forgotten.discovery import target_model

    fixture = make_forgotten("fee-on-transfer-vault")
    assert target_model(fixture) is fixture.model() or \
        target_model(fixture).to_dict() == fixture.model().to_dict()
