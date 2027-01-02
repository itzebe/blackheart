"""Acceptance bar for the brain: observe, decide, learn, invent.

The load-bearing claims are: a belief holds only what an engine observed; a
decision is priced with its sample size; an engine that cannot act is refused and
never invoked; the ledger makes the next run smarter; a tampered ledger is
detected; a positive outcome carries what it still needs; and invention proposes
a class without ever registering a model.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from blackheart.brain import Belief, BeliefUnavailable, STATUSES, invent, think
from blackheart.brain.ledger import Outcome, OutcomeLedger
from blackheart.invariants.registry import TARGET_SPECS

FIXTURES = Path(__file__).parent / "fixtures"


def test_a_belief_holds_only_what_an_engine_observed() -> None:
    belief = Belief.observe(str(FIXTURES / "roles"))
    assert belief.operations >= 2
    assert belief.invariants, "the model derived invariants"
    assert belief.language == "solidity"
    assert belief.complete is True
    assert belief.signature and len(belief.signature) == 16
    # The signature is structural: two observations of the same tree agree.
    assert Belief.observe(str(FIXTURES / "roles")).signature == belief.signature


def test_a_tree_with_no_model_has_no_belief(tmp_path: Path) -> None:
    empty = tmp_path / "prose_only"
    empty.mkdir()
    (empty / "README.md").write_text("no code here\n", encoding="utf-8")
    with pytest.raises(BeliefUnavailable):
        Belief.observe(str(empty))


def test_a_model_with_no_invariant_is_exhausted_never_clean(tmp_path: Path) -> None:
    result = think(str(FIXTURES / "registry_plain"),
                   ledger=OutcomeLedger(tmp_path / "l.jsonl"))
    assert result.status == "EXHAUSTED"
    assert result.status in STATUSES
    assert result.outcomes == [], "no engine can falsify a property that does not exist"
    assert "invent" in result.next_action["command"]


def test_the_deliberation_prices_a_decision_with_its_sample_size(tmp_path: Path) -> None:
    result = think(str(FIXTURES / "roles"), budget=1, depth=2,
                   ledger=OutcomeLedger(tmp_path / "l.jsonl"))
    first = result.decisions[0]
    assert first.option == "certify", "the bounded-exhaustive engine leads on a fresh ledger"
    assert "expected value" in first.reason and "(n=0)" in first.reason
    # The price is re-derivable from the record, never trusted.
    assert first.ev == pytest.approx(first.posterior * first.stake - first.cost)


def test_a_witness_is_the_engines_word_and_says_what_it_still_needs(tmp_path: Path) -> None:
    result = think(str(FIXTURES / "roles"), budget=1, depth=2,
                   ledger=OutcomeLedger(tmp_path / "l.jsonl"))
    assert result.status == "WITNESS"
    assert result.witness_option == "certify"
    assert result.outcomes[0]["verdict"] == "CERTIFIED"
    assert result.residual["kind"] == "NO_DEPLOYMENT", "a model witness is not live"
    assert "--poc" in result.next_action["command"]


def test_a_miss_is_a_bound_never_a_clean_target(tmp_path: Path) -> None:
    result = think(str(FIXTURES / "roles"), budget=1, depth=1,
                   ledger=OutcomeLedger(tmp_path / "l.jsonl"),
                   allow=("relations",))
    assert result.status in ("NO_WITNESS", "BUDGET")
    assert result.status not in ("CLEAN", "SAFE", "SECURE")
    assert result.residual and result.residual.get("kind")


def test_an_engine_that_cannot_act_is_refused_and_never_invoked(tmp_path: Path) -> None:
    # One operation: a multi-step engine has nothing to chain.
    result = think(str(FIXTURES / "registry_plain"), budget=3,
                   ledger=OutcomeLedger(tmp_path / "l.jsonl"),
                   allow=("plan", "metamorphic"))
    assert result.outcomes == [], "a refused engine must not be invoked"
    reasons = " ".join(d.reason for d in result.decisions)
    assert "refused" in reasons or result.status == "EXHAUSTED"


def test_the_ledger_makes_the_next_run_smarter(tmp_path: Path) -> None:
    ledger = OutcomeLedger(tmp_path / "l.jsonl")
    shape = Belief.observe(str(FIXTURES / "roles")).signature
    for _ in range(3):
        ledger.record(Outcome(shape, "relations", True, "LEAD"))
    posterior, n = ledger.posterior(shape, "relations", 0.30)
    assert n == 3 and posterior > 0.7, "three wins outrank the starting rate"
    # Once the shape has shown `certify` missing, the shape's own evidence flips
    # the order: that is what learning is for (the shipped prior favours certify).
    for _ in range(3):
        ledger.record(Outcome(shape, "certify", False, "NO_VIOLATION"))
    result = think(str(FIXTURES / "roles"), budget=2, depth=2, ledger=ledger,
                   allow=("certify", "relations"))
    assert result.decisions[0].option == "relations", (
        "an engine that has paid on this shape is chosen first")
    assert result.decisions[0].n == 3


def test_the_base_rate_is_measured_once_an_option_has_run_anywhere(
        tmp_path: Path) -> None:
    ledger = OutcomeLedger(tmp_path / "l.jsonl")
    prior, n, source = ledger.base_rate("certify", 0.55)
    assert (prior, n) == (0.55, 0) and source == "declared prior"
    for _ in range(3):
        ledger.record(Outcome("shapeA", "certify", True, "CERTIFIED"))
    prior, n, source = ledger.base_rate("certify", 0.55)
    assert n == 3 and prior == pytest.approx(0.8)
    assert "global rate" in source
    # A shape never seen starts from that measured rate, not from the prior.
    assert ledger.posterior("shapeB", "certify", 0.55) == (pytest.approx(0.8), 0)


def test_a_tampered_ledger_is_detected(tmp_path: Path) -> None:
    ledger = OutcomeLedger(tmp_path / "l.jsonl")
    ledger.record(Outcome("shape", "certify", False, "NO_VIOLATION"))
    assert ledger.verify().get("ok") is True
    lines = (tmp_path / "l.jsonl").read_text(encoding="utf-8").splitlines()
    row = json.loads(lines[0])
    row["content"]["found"] = True
    lines[0] = json.dumps(row)
    (tmp_path / "l.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert ledger.verify().get("ok") is False, "an edited outcome is not believed"


def test_invention_proposes_a_class_and_never_registers_it(tmp_path: Path) -> None:
    report = invent(str(FIXTURES / "brain" / "invent_target"), out=str(tmp_path / "scaffold"))
    (proposal,) = report.proposals
    assert proposal.construct == "inline-assembly" and proposal.count == 3
    assert proposal.blinds == ("*",), "an unreadable construct blinds every class"
    scaffold = Path(proposal.scaffold)
    assert scaffold.exists()
    text = scaffold.read_text(encoding="utf-8")
    assert "pytest.mark.skip" in text, "a proposal is a plan, not a model"
    assert "inline-assembly" not in TARGET_SPECS, "invention never registers a model"
    assert "not a claim that the target is safe" in invent(
        str(FIXTURES / "solvency")).note


def test_without_an_authority_the_brain_is_blocked_not_unrestricted(tmp_path: Path) -> None:
    from blackheart.toolchain.enforce import no_authority

    with no_authority():
        result = think(str(FIXTURES / "roles"), budget=1, depth=2,
                       ledger=OutcomeLedger(tmp_path / "l.jsonl"))
    assert result.status == "BLOCKED"
    assert result.outcomes == []
    assert "--compatibility" in result.next_action["command"]


def test_no_status_is_a_clean_target() -> None:
    assert "CLEAN" not in STATUSES and "SAFE" not in STATUSES
    assert set(STATUSES) == {"WITNESS", "CANDIDATE", "LEAD", "NO_WITNESS",
                             "BUDGET", "EXHAUSTED", "BLOCKED"}


def test_the_cli_runs_the_deliberation_and_reports_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from blackheart.cli import main

    ledger = str(tmp_path / "cli.jsonl")
    code = main(["brain", "think", "--source", str(FIXTURES / "roles"),
                 "--budget", "1", "--depth", "2", "--ledger", ledger])
    out = capsys.readouterr().out
    assert code == 0
    assert "status: WITNESS" in out and "decisions:" in out
    # `status` reads the same ledger the run just wrote, so it is not empty.
    assert main(["brain", "status", "--ledger", ledger, "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["runs"] == 1 and summary["options"]["certify"]["found"] == 1


# --------------------------------------------------------------------------- #
# The closed limits: every falsifier is an option, the priors are measured, the
# stake is read from the state, learning transfers across shapes, and invention
# sends the operator to a reader that already exists.
# --------------------------------------------------------------------------- #
def test_every_falsifier_is_an_option_and_every_instrument_is_named() -> None:
    from blackheart.brain.options import NOT_OPTIONS, OPTIONS

    keys = {o.key for o in OPTIONS}
    assert keys == {"certify", "plan", "relations", "metamorphic", "flash",
                    "formulate", "bmc"}
    assert not (keys & set(NOT_OPTIONS)), "an engine is an option or an exclusion"
    assert set(NOT_OPTIONS) == {"lift", "bugfactory", "apparatus", "scan",
                               "coverage", "taxonomy", "aihunt"}
    doc = (Path(__file__).parent.parent / "docs" / "BRAIN.md").read_text(
        encoding="utf-8")
    for key in sorted(keys | set(NOT_OPTIONS)):
        assert f"`{key}`" in doc, f"docs/BRAIN.md must name {key}"


def test_the_belief_reads_the_registry_and_the_source_protocols_alike() -> None:
    from blackheart.invariants.registry import make_target

    registry = Belief.from_model(make_target("vulnerable"), language="model")
    assert registry.operations >= 2, "the invariant engine's Target exposes ops()"
    # A registry model *names* its invariants ("no-material-attacker-profit"), so
    # its value is read from the state instead -- that fallback is the point.
    assert registry.families == ()
    assert registry.assets and registry.value_bearing
    source = Belief.observe(str(FIXTURES / "solvency"))
    assert source.operations >= 2 and source.families == ("conservation", "solvency")


def test_a_family_is_read_in_both_spellings() -> None:
    from blackheart.brain.belief import family_of

    assert family_of("authorization:feeBps") == "authorization"
    assert family_of("VulnerableBank:solvency:balanceOf-SolvencyToken") == "solvency"
    assert family_of("VulnerableToken:conservation:_balances-_totalSupply") == (
        "conservation")
    assert family_of("no-material-attacker-profit") == ""
    assert family_of("") == ""


def test_the_stake_is_measured_from_the_state_and_stays_bounded() -> None:
    from blackheart.invariants.registry import make_target

    solvency = Belief.observe(str(FIXTURES / "solvency"))
    assert "VulnerableBank.balanceOf" in solvency.assets
    assert solvency.claim_magnitude >= 0
    assert 1.0 <= solvency.exposure <= 7.0, "the stake is bounded, never unbounded"
    thin = Belief.from_model(make_target("vulnerable"), language="model")
    assert solvency.exposure > thin.exposure, (
        "more asset families outrank fewer; the weight is read, not guessed")


def test_bmc_certifies_a_bridged_break_and_replays_it(tmp_path: Path) -> None:
    result = think(str(FIXTURES / "privileged_config"), budget=1, depth=2,
                   allow=("bmc",), ledger=OutcomeLedger(tmp_path / "l.jsonl"))
    assert result.status == "WITNESS"
    assert result.witness_option == "bmc"
    assert result.outcomes[0]["verdict"] == "CERTIFIED"
    assert "replayed" in result.outcomes[0]["detail"]


def test_bmc_is_refused_when_no_family_can_be_bridged() -> None:
    from blackheart.brain.options import by_key
    from blackheart.invariants.registry import make_target

    belief = Belief.from_model(make_target("vulnerable"), language="model")
    reason = by_key("bmc").needs(belief)
    assert reason and "no invariant in a family" in reason


def test_formulate_is_offered_and_never_calls_a_lead_a_witness(tmp_path: Path) -> None:
    result = think(str(FIXTURES / "roles"), budget=1, depth=2, max_sequences=5_000,
                   allow=("formulate",), ledger=OutcomeLedger(tmp_path / "l.jsonl"))
    assert result.outcomes, "the option ran"
    assert result.outcomes[0]["option"] == "formulate"
    assert result.outcomes[0]["verdict"] in ("LEAD", "INCOMPLETE", "NO_DIVERGENCE")
    assert result.status in STATUSES and result.status not in (
        "CLEAN", "SAFE", "SECURE")


def test_a_prior_is_never_invented_from_no_run() -> None:
    from blackheart.brain.calibrate import calibrate

    # The registry leg cannot exercise `bmc`: its models name their invariants
    # ("no-material-attacker-profit"), so no family can be bridged. That is a
    # measurement of zero runnable targets, which is not evidence of anything.
    report = calibrate(pairs=1, option_keys=("bmc",), depth=1, max_sequences=1_000,
                       corpus="registry")
    (measurement,) = report.measurements
    assert measurement.vulnerable_runs == 0
    assert measurement.prior is None, "no runnable target is no evidence"
    assert report.measured == {}
    assert "bmc" in report.unmeasured
    assert "unmeasured: bmc" in report.render()


def test_the_rendered_priors_module_reloads_to_the_same_numbers(
        tmp_path: Path) -> None:
    import importlib.util

    from blackheart.brain.priors import render

    source = render({"certify": 0.42}, {"date": "2026-01-01", "pairs": 3},
                    {"bmc": "no runnable model"})
    path = tmp_path / "priors_copy.py"
    path.write_text(source, encoding="utf-8")
    spec = importlib.util.spec_from_file_location("priors_copy", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.MEASURED == {"certify": 0.42}
    assert module.PROVENANCE["pairs"] == 3
    assert module.UNMEASURED == {"bmc": "no runnable model"}


def test_the_shipped_priors_are_measured_and_their_provenance_names_the_corpus() -> None:
    from blackheart.brain.options import OPTIONS, prior_source
    from blackheart.brain.priors import MEASURED, PROVENANCE, UNMEASURED

    assert MEASURED, "the shipped tree carries a measured calibration"
    assert set(MEASURED) <= {o.key for o in OPTIONS}
    assert all(0.0 <= p <= 1.0 for p in MEASURED.values())
    assert PROVENANCE.get("corpus") and PROVENANCE.get("date")
    assert PROVENANCE.get("pairs", 0) >= 1
    # Both legs are named, and `bmc` is measured on the source leg -- the reason
    # it had no prior at all was that the registry names its invariants.
    assert "source" in PROVENANCE["corpus"]
    assert PROVENANCE.get("source_pairs", 0) >= 1
    assert "bmc" in MEASURED
    for option in OPTIONS:
        assert option.key in MEASURED or option.key in UNMEASURED, (
            f"{option.key} has neither a measurement nor a stated reason")
        if option.key not in UNMEASURED:
            assert "declared" not in prior_source(option.key)
    for key, reason in UNMEASURED.items():
        assert reason and "unmeasured" in prior_source(key)


def test_the_trace_says_how_many_priors_are_measured(tmp_path: Path) -> None:
    result = think(str(FIXTURES / "roles"), budget=0,
                   ledger=OutcomeLedger(tmp_path / "l.jsonl"))
    line = next(t for t in result.trace if t.startswith("priors: "))
    assert "measured" in line


def test_a_relation_lead_points_at_the_lift_then_the_price() -> None:
    from blackheart.brain.deliberate import _next_action

    lift = _next_action("LEAD", "src", "relations", 3)
    assert "relations" in lift["command"] and "--execute" in lift["command"]
    price = _next_action("LEAD", "src", "metamorphic", 3)
    assert "value analyse" in price["command"]


def test_invention_names_a_reader_that_already_exists(tmp_path: Path) -> None:
    report = invent(str(FIXTURES / "brain" / "invent_target"))
    (proposal,) = report.proposals
    assert proposal.covered, "inline assembly is already readable"
    assert "front-end:ast" in proposal.remedy
    assert "already readable by" in report.render()
    assert "model-gaps --escalate" in report.render()
    with_out = invent(str(FIXTURES / "brain" / "invent_target"),
                      out=str(tmp_path / "s"))
    text = Path(with_out.proposals[0].scaffold).read_text(encoding="utf-8")
    assert "Already readable by" in text


# --------------------------------------------------------------------------- #
# Round 5: no engine silently absent, the source leg measures bmc, a witness
# carries the value engine's ledger, and invention's loop closes.
# --------------------------------------------------------------------------- #
def test_no_engine_in_the_register_is_silently_absent() -> None:
    from blackheart.brain.inventory import ROLES, check, inventory, render
    from blackheart.semantics import SEMANTICS

    rows, unclassified = inventory()
    assert unclassified == [], f"unclassified engines: {unclassified}"
    assert {r.name for r in rows} == set(SEMANTICS)
    assert check() == [], check()
    # Every engine gets a role, and every non-option role states its reason.
    for row in rows:
        assert row.role in ROLES
        assert row.detail, row.name
    assert "UNCLASSIFIED" not in render()


def test_a_new_engine_cannot_land_without_a_decision(monkeypatch) -> None:
    import sys

    from blackheart.brain.inventory import check

    # The register is patched on the module object: the package re-exports a
    # function per module, so `import blackheart.brain.inventory as x` would bind
    # the function rather than the module.
    module = sys.modules["blackheart.brain.inventory"]
    monkeypatch.setitem(module.SEMANTICS, "brand-new-engine", "declarative-model")
    problems = check()
    assert any("unclassified: brand-new-engine" in p for p in problems), problems


def test_the_register_names_every_options_engine() -> None:
    from blackheart.brain.inventory import OPTION, inventory
    from blackheart.brain.options import NOT_OPTIONS, OPTIONS
    from blackheart.semantics import SEMANTICS

    rows, _ = inventory()
    claimed = {r.detail for r in rows if r.role == OPTION}
    assert claimed == {o.key for o in OPTIONS}
    # The brain's own four choosers were absent from the register entirely, so a
    # witness from one of them had no semantics family at all.
    for name in ("relations", "metamorphic", "flash", "formulate"):
        assert SEMANTICS.get(name) == "declarative-model", name
    assert claimed & set(NOT_OPTIONS) == set(), (
        "an instrument and an option must not share a name")


def test_the_source_leg_measures_bmc_and_skips_a_pair_that_is_not_a_control(
        monkeypatch) -> None:
    import sys

    from blackheart.brain.calibrate import SourcePair, calibrate

    # ``blackheart.brain.calibrate`` resolves to the function, not the module, so
    # the pair list is patched on the module object itself.
    cal = sys.modules["blackheart.brain.calibrate"]

    # One real pair, so the family engine has something it can act on: the
    # registry models name their invariants and `bmc` cannot bridge them.
    monkeypatch.setattr(cal, "SOURCE_PAIRS", (SourcePair(
        "privileged-config", "privileged_config", "VulnerableConfig",
        "GuardedConfig", "authorization"),))
    report = calibrate(pairs=0, depth=2, max_sequences=4000,
                       bmc_seconds=15.0, option_keys=("bmc",), corpus="source")
    (measurement,) = report.measurements
    assert report.source_pairs == 1
    assert measurement.prior is not None, "the source leg measured bmc"
    assert measurement.vulnerable_hits >= 1, "it certified the vulnerable twin"
    assert measurement.guarded_flags == 0, "and stayed quiet on the guarded twin"

    # A twin that does not declare the pair's family is not a control: the pair is
    # skipped with its reason instead of being counted as a miss.
    monkeypatch.setattr(cal, "SOURCE_PAIRS", (SourcePair(
        "mispaired", "solvency", "VulnerableBank", "SafeBank",
        "role-authorization"),))
    skipped = calibrate(pairs=0, depth=2, option_keys=("bmc",), corpus="source")
    assert skipped.source_pairs == 0
    assert any("role-authorization" in reason for reason in skipped.skipped_pairs)


def test_a_witness_carries_the_value_engines_own_ledger(tmp_path: Path) -> None:
    result = think(str(FIXTURES / "roles"), budget=1, depth=3,
                   ledger=OutcomeLedger(tmp_path / "l.jsonl"))
    assert result.status == "WITNESS"
    assert result.impact, "the certifier prices its counterexample"
    for key in ("attacker_profit", "victim_loss", "protocol_loss",
                "financial_impact_established"):
        assert key in result.impact, key
    rendered = result.render()
    assert "impact:" in rendered and "the value engine's ledger" in rendered
    # The ledger's numbers are the engine's, not a number the brain invented.
    assert result.impact["invariant_id"] == result.witness["invariant_id"]
    # And the number is still not a decision: the next step is the gate.
    assert "bounty gate" in result.next_action.get("then", "")


def test_the_brain_never_reads_or_writes_an_eligibility_decision() -> None:
    import ast

    root = Path(__file__).parent.parent / "blackheart" / "brain"
    for path in sorted(root.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            elif isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            for name in names:
                assert "bounty" not in name and "findings" not in name, (
                    f"{path.name} imports {name}: eligibility is the gate's "
                    f"decision, never the brain's")
    from blackheart.brain.deliberate import BrainResult

    assert not (set(BrainResult.__dataclass_fields__)
                & {"eligible", "payable", "payout", "disposition"})


def test_invent_verify_closes_the_loop_on_the_implementation() -> None:
    from blackheart.brain.invent import verify_construct

    tree = str(FIXTURES / "brain" / "invent_target")
    open_gap = verify_construct(tree, "inline-assembly", was=3, contract="Heavy")
    assert open_gap.status == "OPEN" and open_gap.now == 3
    closed = verify_construct(tree, "inline-assembly", was=3, contract="Readable")
    assert closed.status == "CLOSED" and closed.now == 0
    assert "modelled or gone" in closed.note
    regressed = verify_construct(tree, "inline-assembly", was=1, contract="Heavy")
    assert regressed.status == "REGRESSED"
    assert "grew from 1 to 3" in regressed.note


def test_a_construct_that_vanished_is_not_a_coverage_claim(tmp_path: Path) -> None:
    from blackheart.brain.invent import verify_construct

    unknown = verify_construct(str(tmp_path), "inline-assembly", was=2)
    assert unknown.status == "UNKNOWN" and "nothing was verified" in unknown.note
    rendered = unknown.render()
    assert "never by itself a claim of coverage" in rendered


def test_a_lead_is_labelled_a_lead_and_never_a_witness(tmp_path: Path) -> None:
    result = think(str(FIXTURES / "solvency"), budget=4, depth=2,
                   ledger=OutcomeLedger(tmp_path / "l.jsonl"))
    if result.status == "WITNESS":  # pragma: no cover - the fixture is a lead
        assert "witness (" in result.render()
        return
    assert result.witness, "the engine's evidence still travels with the result"
    rendered = result.render()
    assert "witness (" not in rendered, "a lead is never printed as a witness"
    assert "lead (" in rendered or "evidence (" in rendered
