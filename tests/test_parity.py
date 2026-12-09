"""Acceptance bar for the top-tool parity ledger and corroboration edge."""

from __future__ import annotations

import json

import pytest

from blackheart.cli import main
from blackheart.parity import CAPABILITIES, TOP_TOOLS, Signal, corroborate
from blackheart.parity.catalog import GAP, STATUSES, module_exists
from blackheart.product import grouped_names


def _signal(engine: str, kind: str, *, refutes: bool = False) -> Signal:
    return Signal(engine, kind, "Pair", "Pair.sol:10", "reentrancy", refutes=refutes)


def test_catalog_covers_every_top_tool() -> None:
    assert {row.tool for row in CAPABILITIES} == set(TOP_TOOLS)


def test_every_non_gap_maps_to_a_real_module() -> None:
    for row in CAPABILITIES:
        assert row.status in STATUSES, row
        if row.status == GAP:
            assert row.limitation and not row.module, row
        else:
            assert module_exists(row.module), row


def test_corroborated_only_with_independent_dynamic_agreement() -> None:
    result = corroborate([_signal("slither", "STATIC"),
                          _signal("foundry", "DYNAMIC")])
    assert result[0].verdict == "CORROBORATED"
    assert result[0].engines == ("foundry", "slither")


def test_same_engine_replay_is_not_independence() -> None:
    result = corroborate([_signal("slither", "STATIC"),
                          _signal("slither", "STATIC")])
    assert result[0].verdict == "SINGLE_SOURCE"
    assert result[0].same_engine_replays == 1


def test_static_consensus_is_not_a_reproduction() -> None:
    signals = [_signal("slither", "STATIC"), _signal("semgrep", "STATIC")]
    assert corroborate(signals)[0].verdict == "INSUFFICIENT_KIND"
    assert corroborate(signals, require_dynamic=False)[0].verdict == "CORROBORATED"


def test_independent_refutation_is_a_conflict() -> None:
    result = corroborate([_signal("slither", "STATIC"),
                          _signal("echidna", "DYNAMIC", refutes=True)])
    assert result[0].verdict == "CONFLICT"
    assert result[0].refutations == 1


def test_all_refutations_are_refuted() -> None:
    result = corroborate([_signal("echidna", "DYNAMIC", refutes=True)])
    assert result[0].verdict == "REFUTED"


def test_unknown_kind_is_rejected() -> None:
    with pytest.raises(ValueError):
        corroborate([_signal("slither", "MAGIC")])


def test_cli_catalog_json(capsys) -> None:
    assert main(["parity", "catalog", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["tools"] == len(TOP_TOOLS)
    assert payload["summary"]["by_status"]["GAP"] >= 1


def test_cli_requires_corroboration(tmp_path, capsys) -> None:
    path = tmp_path / "signals.json"
    path.write_text(json.dumps([{
        "engine": "slither", "kind": "static", "component": "Pair",
        "location": "Pair.sol:10", "category": "reentrancy",
    }]))
    assert main(["parity", "corroborate", str(path), "--require-corroboration"]) == 1


def test_cli_corroborates_static_and_dynamic(tmp_path, capsys) -> None:
    path = tmp_path / "signals.json"
    path.write_text(json.dumps([
        {"engine": "slither", "kind": "static", "component": "Pair",
         "location": "Pair.sol:10", "category": "reentrancy"},
        {"engine": "foundry", "kind": "dynamic", "component": "Pair",
         "location": "Pair.sol:10", "category": "reentrancy"},
    ]))
    assert main(["parity", "corroborate", str(path), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data[0]["verdict"] == "CORROBORATED"


def test_guide_includes_parity() -> None:
    assert "parity" in grouped_names()
