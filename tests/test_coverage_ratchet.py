"""Acceptance bar for the semantic coverage ratchet.

The ratchet is only worth having if it (a) measures a fixed corpus, (b) treats a
missing tree as a gap rather than a pass, and (c) does not buy coverage by
weakening a guarded twin. These tests pin all three, plus the named-protocol win
that justified the first construct fix.
"""

from __future__ import annotations

import json
from pathlib import Path

from blackheart import cli
from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.control import load_source_tree
from blackheart.ingest.ratchet import measure_corpus, render
from blackheart.ingest.synthesize import synthesize
from blackheart.pipeline import _contract_registry, _source_contracts

ROOT = Path(__file__).resolve().parents[1]


def _manifest(tmp_path: Path, trees: list[dict], min_rate: float = 0.8) -> Path:
    path = tmp_path / "corpus.json"
    path.write_text(json.dumps({"version": 1, "min_rate": min_rate, "trees": trees}),
                    encoding="utf-8")
    return path


def _contracts(tree: str):
    files = load_source_tree(str(ROOT / tree))
    return _source_contracts(files)


def _ops(contract, registry):
    target, _report = synthesize(contract, registry=registry)
    return [o for o in target.op_models() if not o.name.startswith("__")]


def test_ratchet_measures_a_fixed_corpus_and_passes(tmp_path):
    manifest = _manifest(tmp_path, [
        {"path": "tests/fixtures/solvency", "kind": "fixture"},
        {"path": "tests/fixtures/token", "kind": "fixture"},
    ])
    report = measure_corpus(manifest, root=ROOT)
    assert report.reachable_statements > 0
    assert report.statement_rate >= 0.8
    assert report.meets_target
    assert "RATCHET: PASS" in render(report)


def test_ratchet_reports_a_missing_tree_as_a_gap(tmp_path):
    manifest = _manifest(tmp_path, [{"path": "does/not/exist", "kind": "x"}])
    report = measure_corpus(manifest, root=ROOT)
    assert report.trees[0].error
    assert report.reachable_statements == 0
    assert not report.meets_target
    assert "[GAP ]" in render(report)


def test_named_protocol_timelock_is_fully_modelled():
    """The first construct fix must be visible as a named-protocol win."""
    tree = ROOT / "benchmarks/historical/vendor/compound-2021-distribution"
    if not tree.is_dir():
        # The pinned source is fetched, not committed (``vendor/`` is ignored),
        # so an unfetched tree is a skip, not a modelling regression.
        import pytest

        pytest.skip("run `blackheart benchmark fetch --case compound-2021-distribution`")
    contracts = _contracts("benchmarks/historical/vendor/compound-2021-distribution")
    registry = _contract_registry(contracts)
    timelock = next(c for c in contracts if c.name == "Timelock")
    ops = _ops(timelock, registry)
    assert len(ops) == 7
    assert all(o.modelled for o in ops), [o.name for o in ops if not o.modelled]


def test_guarded_twin_stays_clean_when_the_model_opens_the_pair():
    contracts = _contracts("tests/fixtures/solvency")
    registry = _contract_registry(contracts)
    for name in ("VulnerableBank", "SafeBank"):
        contract = next(c for c in contracts if c.name == name)
        ops = _ops(contract, registry)
        assert ops and all(o.modelled for o in ops), name
    safe = next(c for c in contracts if c.name == "SafeBank")
    target, _report = synthesize(safe, registry=registry)
    cert = certify(target, CertifyConfig(max_depth=3, price_findings=False))
    assert not cert.broke, cert.verdict_line()


def test_ratchet_cli_exit_codes(tmp_path, monkeypatch):
    monkeypatch.chdir(ROOT)
    manifest = _manifest(tmp_path, [
        {"path": "tests/fixtures/solvency", "kind": "fixture"},
    ])
    assert cli.main(["coverage", "--ratchet", str(manifest)]) == 0
    assert cli.main(["coverage", "--ratchet", str(manifest),
                     "--min-rate", "1.1"]) == 1
