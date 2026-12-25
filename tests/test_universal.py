"""The universal layer: ingest, discovery, gaps, adapters, reuse, isolation.

These are the acceptance bars for ``blackheart/universal/``. The heavy
end-to-end runs are marked ``slow`` because they execute real engines (the
source pipeline, a Foundry PoC, ``aptos move test``); everything else is a fast
unit that still runs real code paths, never a mock.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from blackheart.universal import (
    AdapterFactory,
    IngestBundle,
    UniversalRunner,
    analyse_gaps,
    discover_technology,
    ingest_bundle,
)
from blackheart.universal.adapters import AdapterState
from blackheart.universal.control import replay_control
from blackheart.universal.semantics import build_semantic_graph
from blackheart.universal.toolchain import ToolchainBuilder

ROOT = Path(__file__).resolve().parents[1]
BUNDLES = ROOT / "tests" / "fixtures" / "universal_bundles"


def _bundle(name: str) -> IngestBundle:
    return IngestBundle.from_dict(json.loads((BUNDLES / f"{name}.json").read_text()))


# -- ingest ------------------------------------------------------------- #

def test_a_bundle_without_a_verifiable_policy_is_blocked():
    record, decision = ingest_bundle(_bundle("incomplete"))
    assert decision.status == "BLOCKED_POLICY"
    assert decision.ready is False
    assert "OFFICIAL BOUNTY POLICY NOT VERIFIED" in " ".join(decision.reasons)


def test_unknown_bundle_keys_are_refused():
    with pytest.raises(ValueError):
        IngestBundle.from_dict({"program": "x", "policy_url": "https://e/x"})


def test_a_chain_native_scope_line_is_an_asset():
    # A Move module path names an asset even though it is not a URL. Dropping it
    # lost the whole scope of every non-EVM programme.
    record, decision = ingest_bundle(_bundle("move_synthetic"))
    assert decision.status == "READY"
    assert "treasury::vault" in record.in_scope_assets


def test_the_engagement_record_is_content_addressed_and_stable():
    a, _ = ingest_bundle(_bundle("evm_synthetic"))
    b, _ = ingest_bundle(_bundle("evm_synthetic"))
    assert a.engagement_id == b.engagement_id
    assert a.digest and a.digest == b.digest
    assert a.sources and a.sources[0].sha256, "every record must cite its source hash"


# -- discovery ---------------------------------------------------------- #

def test_discovery_confirms_the_evm_stack_from_content():
    tech = discover_technology(str(ROOT / "tests" / "fixtures" / "solvency"))
    assert tech.ecosystem == "evm"
    assert tech.ecosystem_confirmed is True
    assert "Solidity" in (tech.confirmed + tech.unconfirmed)
    assert any("forge" in tool.name or "anvil" in tool.name
               for tool in tech.requirements)


def test_discovery_confirms_move_and_does_not_gate_an_aptos_tree_on_sui():
    tech = discover_technology(str(ROOT / "tests" / "fixtures" / "move_ledger" / "vulnerable"))
    assert tech.ecosystem == "move-aptos"
    assert tech.vm.startswith("Move VM")
    gaps = analyse_gaps(tech)
    assert any(g.tool == "aptos" for g in gaps.gaps)
    assert all(not g.required for g in gaps.gaps if g.tool == "sui"), (
        "an Aptos tree must not require the Sui CLI")
    assert not gaps.blocking, "nothing required is missing for a present aptos CLI"


def test_discovery_reports_an_unknown_tree_as_unknown():
    tech = discover_technology(str(ROOT / "tests" / "fixtures" / "universal_adapters"))
    assert tech.ecosystem in ("unknown", "web", "javascript", "python")
    if tech.ecosystem == "unknown":
        assert tech.ecosystem_confirmed is False


# -- semantic intelligence ---------------------------------------------- #

def test_semantics_derive_accounting_invariants_from_source():
    graph = build_semantic_graph(str(ROOT / "tests" / "fixtures" / "solvency"))
    assert graph.model_kind == "solidity"
    assert graph.entities and graph.functions
    assert any("solvency" in i.inv_id for i in graph.invariants)


def test_semantics_derive_the_move_supply_invariant():
    graph = build_semantic_graph(
        str(ROOT / "tests" / "fixtures" / "move_ledger" / "vulnerable"))
    assert graph.model_kind == "move"
    assert any("supply-authorization" in i.inv_id for i in graph.invariants)


# -- adapter factory ---------------------------------------------------- #

def test_an_adapter_is_validated_only_after_its_reference_checks_run(tmp_path):
    factory = AdapterFactory(store_root=tmp_path / "store")
    descriptor = json.loads((ROOT / "tests" / "fixtures" / "universal_adapters"
                             / "local_ledger.json").read_text())
    result = factory.build(descriptor, workdir=str(ROOT), write_tests=True,
                           run_tests=True)
    assert result.probe["state"] == AdapterState.READY.value
    assert result.validated is True
    assert result.status == "VALIDATED"
    assert all(c["passed"] for c in result.checks)
    # Registered, and the record is on disk.
    assert list((tmp_path / "store" / "adapters").glob("*.json"))


def test_an_adapter_whose_reference_behaviour_is_wrong_is_rejected(tmp_path):
    factory = AdapterFactory(store_root=tmp_path / "store")
    descriptor = json.loads((ROOT / "tests" / "fixtures" / "universal_adapters"
                             / "local_ledger.json").read_text())
    descriptor["reference"][0]["expect_exit"] = 3   # a claim the tool does not make
    result = factory.build(descriptor, workdir=str(ROOT), run_tests=True)
    assert result.validated is False
    assert result.status == "REJECTED"
    assert result.failed_check


# -- the language control ----------------------------------------------- #

_PY_STEPS = [{"action": "transfer", "actor": "attacker",
              "params": {"to": "alice", "amount": 1}}]


def test_a_language_witness_is_controlled_by_replaying_it_on_the_twin():
    replay = replay_control(
        source=str(ROOT / "tests" / "fixtures" / "aede_python" / "vulnerable_token.py"),
        control=str(ROOT / "tests" / "fixtures" / "aede_python" / "guarded_token.py"),
        steps=_PY_STEPS)
    assert replay.status == "CONTROL_DISCRIMINATED", replay.detail
    assert replay.target["status"] == "REPRODUCED"
    assert replay.control["status"] == "FAIL"
    assert replay.to_dict()["verifier_semantics"] == "dynamic-python"


def test_a_witness_the_twin_reproduces_is_not_a_defect_of_the_target():
    replay = replay_control(
        source=str(ROOT / "tests" / "fixtures" / "aede_python" / "vulnerable_token.py"),
        control=str(ROOT / "tests" / "fixtures" / "aede_python" / "vulnerable_token.py"),
        steps=_PY_STEPS)
    assert replay.status == "CONTROL_ALSO_VULNERABLE", replay.detail


def test_an_unsupported_model_kind_is_named_not_guessed():
    replay = replay_control(
        source=str(ROOT / "tests" / "fixtures" / "move_ledger" / "vulnerable"),
        control=str(ROOT / "tests" / "fixtures" / "move_ledger" / "guarded"),
        steps=_PY_STEPS)
    assert replay.status in ("UNSUPPORTED", "UNAVAILABLE")
    assert replay.detail


# -- toolchain reuse and rollback --------------------------------------- #

def test_rollback_removes_only_what_the_build_added(tmp_path):
    install_root = tmp_path / "install"
    install_root.mkdir()
    keep = install_root / "pre-existing"
    keep.write_text("not ours", encoding="utf-8")
    added = install_root / "added-by-build"
    added.write_text("ours", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.write_text("never ours", encoding="utf-8")

    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({
        "rollback": {"root": str(install_root),
                     "files": [str(added), str(outside)]},
    }), encoding="utf-8")

    builder = ToolchainBuilder(store_root=tmp_path / "store", install_root=install_root)
    report = builder.rollback(manifest)
    assert str(added) in report["removed"]
    assert not added.exists()
    assert keep.exists(), "a file that predates the build is never removed"
    assert outside.exists(), "a file outside the install root is never touched"
    assert str(outside) in report["not_removed"]


def test_a_component_name_under_out_of_scope_is_an_excluded_asset():
    # "RewardLedger" is a component; "third-party integrations" is a class. A
    # single identifier under the exclusion heading is the former.
    data = json.loads((BUNDLES / "evm_novel.json").read_text())
    data["policy_text"] = data["policy_text"].replace(
        "- Third-party integrations", "- Third-party integrations\n- RewardLedger")
    record, _ = ingest_bundle(IngestBundle.from_dict(data))
    assert "RewardLedger" in record.exclusions
    assert not any(i.asset == "RewardLedger" and i.in_scope for i in record.scope)


def test_a_policy_exclusion_wins_over_an_in_scope_line():
    data = json.loads((BUNDLES / "evm_novel.json").read_text())
    data["policy_text"] = data["policy_text"].replace(
        "- Third-party integrations", "- Third-party integrations\n- RewardLedger")
    record, _ = ingest_bundle(IngestBundle.from_dict(data))
    entry = next(i for i in record.scope if i.asset == "RewardLedger")
    assert entry.in_scope is False


# -- isolation ---------------------------------------------------------- #

def test_two_engagements_keep_separate_state(tmp_path):
    runner = UniversalRunner(base_root=tmp_path / "base", store_root=tmp_path / "store")
    a, _ = ingest_bundle(_bundle("evm_synthetic"))
    b, _ = ingest_bundle(_bundle("move_synthetic"))
    dir_a = runner.engagement_dir(a.engagement_id)
    dir_b = runner.engagement_dir(b.engagement_id)
    assert dir_a != dir_b
    (dir_a / "evidence").mkdir(parents=True)
    (dir_a / "evidence" / "only-a.json").write_text("{}", encoding="utf-8")
    assert not (dir_b / "evidence" / "only-a.json").exists()
    # The durable store is keyed per engagement, so a later run cannot read
    # another engagement's evidence through it.
    runner.store.record_engagement({**a.to_dict(), "status": "LEAD"})
    assert runner.store.get("engagement", a.engagement_id) is not None
    assert runner.store.get("engagement", b.engagement_id) is None


def test_one_engagement_is_one_live_run(tmp_path):
    runner = UniversalRunner(base_root=tmp_path / "base", store_root=tmp_path / "store")
    root = runner.engagement_dir("locked")
    root.mkdir(parents=True)
    assert runner._acquire_lock(root) is True
    assert runner._acquire_lock(root) is False, "a live holder is not stolen from"
    runner._release_lock(root)
    assert runner._acquire_lock(root) is True
    runner._release_lock(root)


def test_a_lock_left_by_a_dead_process_is_recovered(tmp_path):
    runner = UniversalRunner(base_root=tmp_path / "base", store_root=tmp_path / "store")
    root = runner.engagement_dir("crashed")
    root.mkdir(parents=True)
    (root / ".run.lock").write_text(json.dumps({"pid": 999_999_999, "at": "x"}))
    assert runner._acquire_lock(root) is True, "an interrupted run must be resumable"
    runner._release_lock(root)


# -- end to end (real engines) ------------------------------------------ #

@pytest.mark.slow
def test_end_to_end_evm_engagement_reaches_an_independently_verified_finding(tmp_path):
    runner = UniversalRunner(base_root=tmp_path / "base", store_root=tmp_path / "store")
    result = runner.run(
        _bundle("evm_novel"),
        source=str(ROOT / "tests" / "fixtures" / "universal_novel" / "RewardLedger.sol"),
        control_source=str(ROOT / "tests" / "fixtures" / "universal_novel"
                           / "RewardLedgerGuarded.sol"),
        contract="RewardLedger", max_depth=4, time_budget=180,
    )
    assert result.status == "FINDING"
    assert result.research["verification"]["disposition"] == "INDEPENDENTLY_VERIFIED"
    assert result.findings
    assert "solvency" in (result.research.get("violated")
                          or result.research.get("verdict", ""))


@pytest.mark.slow
def test_an_excluded_contract_is_a_lead_not_a_finding(tmp_path):
    data = json.loads((BUNDLES / "evm_novel.json").read_text())
    data["policy_text"] = data["policy_text"].replace(
        "- Third-party integrations", "- Third-party integrations\n- RewardLedger")
    data["program"] = "Novel Reward Ledger (excluded)"
    runner = UniversalRunner(base_root=tmp_path / "base", store_root=tmp_path / "store")
    result = runner.run(
        IngestBundle.from_dict(data),
        source=str(ROOT / "tests" / "fixtures" / "universal_novel" / "RewardLedger.sol"),
        control_source=str(ROOT / "tests" / "fixtures" / "universal_novel"
                           / "RewardLedgerGuarded.sol"),
        contract="RewardLedger", max_depth=4, time_budget=180)
    assert result.status == "LEAD"
    assert any("OUT OF SCOPE" in b for b in result.blockers)
    # The engagement's own finding store must not keep a CONFIRMED record for an
    # excluded contract: the permanent record is the one that matters.
    from blackheart.findings import FindingRepository, FindingVerdict

    repo = FindingRepository(tmp_path / "base" / "novel-reward-ledger-excluded"
                             / "evidence" / "findings")
    records = repo.all()
    assert records, "the engagement recorded its lead rather than dropping it"
    assert all(r.status != FindingVerdict.CONFIRMED.value for r in records)


@pytest.mark.slow
def test_a_second_run_reuses_the_toolchain_and_the_research(tmp_path):
    runner = UniversalRunner(base_root=tmp_path / "base", store_root=tmp_path / "store")
    kwargs = dict(source=str(ROOT / "tests" / "fixtures" / "universal_novel" / "RewardLedger.sol"),
                  control_source=str(ROOT / "tests" / "fixtures" / "universal_novel"
                                     / "RewardLedgerGuarded.sol"),
                  contract="RewardLedger", max_depth=4, time_budget=180)
    first = runner.run(_bundle("evm_novel"), **kwargs)
    second = runner.run(_bundle("evm_novel"), **kwargs)
    phases = {p.phase: p.status for p in second.phases}
    assert phases["provision"] == "REUSED"
    assert phases["research"] == "REUSED"
    assert phases["verify"] == "REUSED"
    assert second.status == first.status
    assert second.research["findings"] == first.research["findings"]


@pytest.mark.slow
def test_end_to_end_move_engagement_uses_the_hunt_engine(tmp_path):
    runner = UniversalRunner(base_root=tmp_path / "base", store_root=tmp_path / "store")
    result = runner.run(
        _bundle("move_synthetic"),
        source=str(ROOT / "tests" / "fixtures" / "move_ledger" / "vulnerable"),
        max_depth=3, time_budget=90,
    )
    assert result.research["engine"] == "hunt"
    assert result.status in ("LEAD", "FINDING")
    assert any("supply-authorization" in f for f in result.findings)


@pytest.mark.slow
def test_a_move_reproduction_runs_on_the_real_move_vm():
    pytest.importorskip("blackheart.repro.move")
    from blackheart.repro.lang import LanguageReproSpec
    from blackheart.repro.move import run_move_repro

    source = ROOT / "tests" / "fixtures" / "universal_move_exec" / "sources" / "token.move"
    broken = run_move_repro(LanguageReproSpec(
        language="move", source=str(source), class_name="Token",
        steps=({"action": "mint", "args": [50]},)))
    if broken.status == "UNAVAILABLE":
        pytest.skip(f"aptos CLI unavailable: {broken.detail}")
    assert broken.status == "REPRODUCED", broken.detail

    held = run_move_repro(LanguageReproSpec(
        language="move", source=str(source), class_name="Token",
        steps=({"action": "transfer", "args": [10]},)))
    assert held.status == "FAIL", held.detail


def test_a_language_with_no_runtime_adapter_is_unsupported_not_clean():
    from blackheart.universal.control import replay_control

    replay = replay_control(
        source=str(ROOT / "tests" / "fixtures" / "aede_js" / "vulnerable_token.js"),
        control=str(ROOT / "tests" / "fixtures" / "aede_js" / "guarded_token.js"),
        steps=[{"action": "transfer", "actor": "attacker",
                "params": {"to": "alice", "amount": 1}}])
    assert replay.status in ("UNSUPPORTED", "UNAVAILABLE"), replay.detail
    assert replay.discriminates is False


def test_a_validated_adapter_is_reused_on_the_next_build(tmp_path):
    from blackheart.environments.registry import EnvironmentRegistry
    from blackheart.universal.adapters import AdapterFactory, load_descriptors

    descriptor = load_descriptors(ROOT / "tests" / "fixtures" / "universal_adapters")[0]
    factory = AdapterFactory(store_root=tmp_path / "store")
    first = factory.build(descriptor, registry=EnvironmentRegistry())
    assert first.status == "VALIDATED" and first.registered
    factory.remember(first)

    second = factory.build(descriptor, registry=EnvironmentRegistry())
    assert second.status == "REUSED", second.status
    assert second.reused_from, "the reused build names the record it came from"
    assert second.registered

    # A changed descriptor is not reused: it is validated again.
    changed = descriptor.to_dict()
    changed["name"] = descriptor.name
    changed["timeout_s"] = descriptor.timeout_s + 1
    third = factory.build(changed, registry=EnvironmentRegistry())
    assert third.status == "VALIDATED", third.status
