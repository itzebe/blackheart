"""A caller-declared invariant the model cannot evaluate is not a clean result.

Measured on the euler benchmark case: it declares conservation over
`eTokenLookup.attacker.users`, a subtree the case's own *seed* creates. No EToken
operation writes that subtree, so the predicate was satisfied on every state, and
the search reported `NO_VIOLATION` over a claim it never tested. The same shape
reported a clean result for a manifest invariant written for a hand-built target.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.invariants.engine import InvariantSpec
from blackheart.ingest.source_model import derive_model_target
from blackheart.pipeline import (
    PipelineConfig,
    _apply_model_config,
    _unasserted_declared,
    _written_state_roots,
)

FIXTURE = Path(__file__).parent / "fixtures" / "solvency"


def _conserved(state) -> bool:
    return True


def _target():
    """A single-contract target: ``_written_state_roots`` reads ``op_models()``."""
    from blackheart.ingest.solidity import scan_source
    from blackheart.ingest.synthesize import synthesize

    source = (FIXTURE / "Solvency.sol").read_text()
    surface = {s.name: s for s in scan_source(source, "Solvency.sol")}[
        "VulnerableBank"]
    target, _report = synthesize(surface)
    return target


def test_a_required_path_the_state_does_not_carry_is_named():
    spec = InvariantSpec("x", "t", _conserved, requires=("nowhere.at.all",))
    assert spec.missing_paths({"a": 1}) == ("nowhere.at.all",)
    assert spec.missing_paths({"nowhere": {"at": {"all": 1}}}) == ()


def test_an_invariant_over_state_the_model_writes_is_still_evaluated():
    """The check must not refuse a legitimate declared invariant."""
    target = _target()
    written = _written_state_roots(target)
    assert written, "the fixture must write something for this test to mean anything"
    root = sorted(written)[0]
    config = PipelineConfig(
        source_path=str(FIXTURE), contract_name="VulnerableBank",
        extra_invariants=(InvariantSpec("ok", "t", _conserved, requires=(root,)),))
    _apply_model_config(target, config)
    assert getattr(target, "unasserted_invariants", ()) == ()
    assert _unasserted_declared(target) == ""


def test_an_invariant_over_a_foreign_path_blocks_a_clean_result():
    target = _target()
    config = PipelineConfig(
        source_path=str(FIXTURE), contract_name="VulnerableBank",
        extra_invariants=(InvariantSpec(
            "euler-solvency", "t", _conserved,
            requires=("eTokenLookup.attacker.users",)),))
    _apply_model_config(target, config)

    unasserted = getattr(target, "unasserted_invariants", ())
    assert unasserted and unasserted[0][0] == "euler-solvency", unasserted

    reason = _unasserted_declared(target)
    assert "euler-solvency" in reason
    assert "eTokenLookup.attacker.users" in reason
    assert "vacuous" in reason


def test_a_seeded_subtree_no_operation_writes_is_foreign():
    """The seed creating the path must not make the invariant evaluable."""
    target = _target()
    config = PipelineConfig(
        source_path=str(FIXTURE), contract_name="VulnerableBank",
        seed={"eTokenLookup": {"attacker": {"users": {"attacker": {"balance": 100}},
                                            "totalBalances": 100}}},
        extra_invariants=(InvariantSpec(
            "euler-solvency", "t", _conserved,
            requires=("eTokenLookup.attacker.users",
                      "eTokenLookup.attacker.totalBalances")),))
    _apply_model_config(target, config)
    assert getattr(target, "unasserted_invariants", ()), "the seed must not licence it"


def test_a_declared_invariant_over_an_absent_path_blocks_a_clean_run(tmp_path):
    """End to end: the run is INCOMPLETE and names the claim it could not test."""
    from blackheart.benchmark.corpus import Case, case_invariants
    from blackheart.pipeline import run_source_pipeline

    case = Case(
        id="absent", title="absent", klass="accounting", contract="VulnerableBank",
        source=str(FIXTURE),
        invariant={"id": "nowhere", "balances": "nowhere.users",
                   "supply": "nowhere.totalBalances"},
    )
    result = run_source_pipeline(PipelineConfig(
        source_path=str(FIXTURE), contract_name="VulnerableBank", max_depth=2,
        extra_invariants=case_invariants(case), write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "INCOMPLETE", result.to_dict()
    reason = " ".join(result.reasons)
    assert "VulnerableBank:nowhere" in reason, reason
    assert "nowhere.users" in reason, reason


def test_the_euler_case_records_what_was_measured_and_what_was_not():
    """The pinned case states the limit instead of implying it was measured."""
    import json

    manifest = (Path(__file__).resolve().parents[1]
                / "benchmarks" / "historical" / "manifest.json")
    case = next(c for c in json.loads(manifest.read_text())["cases"]
                if c["id"] == "euler-2023-donation")
    # The real storage the ledger lives in, so a reader checks the right place.
    assert "AssetStorage" in case["notes"]
    # What the model does derive, named exactly as the invariant id spells it.
    assert ("conservation:__ns_AssetStorage.users.balance-"
            "__ns_AssetStorage.totalBalances") in case["notes"]
    # What was not obtained, and the bound that stopped it.
    assert "bounded negative" in case["notes"]
    assert "opaque" in case["notes"]
