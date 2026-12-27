"""Acceptance bar for the attack-artifact portfolio (``blackheart poison``).

The point of the layer is *variety*: a single generator returns one harness / five
PoC forms; this returns a diverse, honestly-labelled portfolio that composes every
engine -- property harnesses, manipulation probes, priced scenarios, model
witnesses and derived controls -- without inventing a finding.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.control import load_source_tree
from blackheart.engines.harnessgen import generate_harnesses
from blackheart.poison import (
    CERTIFIED_LEAD,
    CONTROL,
    HARNESS,
    LEAD,
    PROBE,
    RENDERED,
    WITNESS,
    poison,
)


def test_generate_harnesses_returns_distinct_attack_types() -> None:
    files = load_source_tree("harnesses/erc4626")
    plans = generate_harnesses(files)
    templates = [p.template for p in plans]
    # the portfolio is the point: more than the one template generate_harness picks
    assert len(templates) >= 2
    # one plan per attack type, never a duplicate label
    assert len(set(templates)) == len(templates)
    assert all(p.solidity.strip() for p in plans)


def test_poison_emits_a_diverse_labelled_portfolio() -> None:
    portfolio = poison("tests/fixtures/solvency")
    kinds = set(portfolio.by_kind)
    # every engine that applies to this fixture contributes its own attack type
    assert {HARNESS, PROBE, WITNESS, CONTROL} <= kinds
    diversity = portfolio.diversity
    assert diversity["distinct_attack_classes"] >= 4
    assert diversity["artifacts"] >= 8
    # the strongest honest statement the portfolio supports
    assert portfolio.verdict == CERTIFIED_LEAD
    assert portfolio.tier == "EXECUTABLE"


def test_every_artifact_carries_an_honest_label() -> None:
    portfolio = poison("tests/fixtures/solvency")
    for artifact in portfolio.artifacts:
        assert artifact.kind and artifact.attack_class and artifact.verdict
        if artifact.kind == HARNESS:
            assert artifact.verdict == RENDERED
        elif artifact.kind == PROBE:
            assert artifact.verdict == LEAD
        elif artifact.kind == WITNESS:
            # a model counterexample is a lead, never a finding
            assert artifact.verdict == CERTIFIED_LEAD
            assert "model counterexample" in " ".join(artifact.notes)
    # a control is derived for the patchable witness and names the same invariant
    witnesses = {a.attack_class for a in portfolio.artifacts if a.kind == WITNESS}
    controls = {a.attack_class for a in portfolio.artifacts if a.kind == CONTROL}
    assert controls and controls <= witnesses


def test_poison_writes_runnable_artifacts(tmp_path: Path) -> None:
    portfolio = poison("tests/fixtures/solvency", out=str(tmp_path))
    written = [a.path for a in portfolio.artifacts if a.path]
    assert written, "the portfolio wrote no artifact to disk"
    tests = list(tmp_path.rglob("*.t.sol"))
    assert tests, "no rendered test was written"
    body = tests[0].read_text(encoding="utf-8")
    assert "function" in body and ("echidna_" in body or "property_" in body)
    # the witness record is a durable artifact too
    assert list((tmp_path / "witnesses").rglob("*.json"))


def test_poison_is_blind_not_clean_on_an_unmodellable_tree(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("prose only, no code\n", encoding="utf-8")
    portfolio = poison(str(tmp_path))
    assert portfolio.tier == "BLIND"
    assert portfolio.verdict == "UNMODELLED"
    assert portfolio.reason  # it says why, never a silent empty success
    assert portfolio.artifacts == []


def test_poison_never_crashes_on_a_non_solidity_tree() -> None:
    # the universal witness tier runs for every modelled language; for a tree with
    # no model the run is BLIND with a reason, never an exception.
    portfolio = poison("tests/fixtures/aede_js")
    assert portfolio.language != "solidity"
    assert portfolio.tier in {"EXECUTABLE", "LEADS_ONLY", "BLIND"}
    if portfolio.by_kind.get(WITNESS):
        assert portfolio.verdict == CERTIFIED_LEAD
