"""Regression tests for the Twyne daily bounty-operations monitor.

The monitor must be fail-closed and read-only: no scope -> no result, no authz
refresh, and never an active test. These tests never touch the network or the
real state directory.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_MONITOR = Path(__file__).resolve().parents[1] / "automations" / "twyne-bounty-ops" / "main.py"


def _load():
    spec = importlib.util.spec_from_file_location("bh_twyne_monitor", _MONITOR)
    module = importlib.util.module_from_spec(spec)
    sys.modules["bh_twyne_monitor"] = module
    spec.loader.exec_module(module)
    return module


CONFIG = {
    "program": "Twyne (Immunefi)",
    "platform": "immunefi",
    "scope_url": "https://immunefi.com/bug-bounty/twyne/information/",
    "program_url": "https://immunefi.com/bug-bounty/twyne/",
    "assets": {
        "0xTwyne/aave-v3-aToken-wrapper": "AUTHORIZED",
        "0xTwyne/twyne-contracts-v1": "PASSIVE_ONLY",
    },
}

ACTIVE_FACTS = {
    "program_present": True,
    "program_active": True,
    "repos": ["github.com/0xTwyne/aave-v3-aToken-wrapper", "github.com/0xTwyne/twyne-contracts-v1"],
    "addresses": [],
    "safe_harbor": True,
    "poc_required": True,
    "kyc_required": False,
    "reward_cap": "50,000",
    "page_bytes": 100,
}


def test_scope_config_matches_recorded_evidence():
    module = _load()
    cfg = module.json.loads(module.CONFIG_PATH.read_text(encoding="utf-8"))
    assert cfg["assets"]["0xTwyne/aave-v3-aToken-wrapper"] == "AUTHORIZED"
    assert cfg["assets"]["0xTwyne/twyne-contracts-v1"] == "PASSIVE_ONLY"


def test_fails_closed_when_scope_cannot_be_fetched(monkeypatch, capsys):
    module = _load()

    def _boom(*_a, **_k):
        raise OSError("network down")

    monkeypatch.setattr(module, "http_get", _boom)
    refreshed = {"called": False}
    monkeypatch.setattr(module, "refresh_authorization", lambda *a, **k: refreshed.__setitem__("called", True))
    monkeypatch.setattr(sys, "argv", ["main.py"])

    rc = module.main()
    assert rc == 2
    assert refreshed["called"] is False, "no authz refresh without a verified scope"
    assert "scope fetch failed" in capsys.readouterr().out


def test_authorized_asset_requires_presence_in_fresh_scope():
    module = _load()
    # Program active but the wrapper repo is gone from the fresh scope.
    facts = dict(ACTIVE_FACTS, repos=["github.com/0xTwyne/twyne-contracts-v1"])
    decisions = module.revalidate_assets(CONFIG, facts)
    assert decisions["0xTwyne/aave-v3-aToken-wrapper"]["status"] == "UNKNOWN"


def test_passive_only_is_never_promoted():
    module = _load()
    decisions = module.revalidate_assets(CONFIG, ACTIVE_FACTS)
    assert decisions["0xTwyne/twyne-contracts-v1"]["status"] == "PASSIVE_ONLY"


def test_inactive_program_blocks_everything():
    module = _load()
    facts = dict(ACTIVE_FACTS, program_active=False)
    decisions = module.revalidate_assets(CONFIG, facts)
    assert all(d["status"] == "UNKNOWN" for d in decisions.values())


def test_diff_snapshot_reports_changes():
    module = _load()
    assert module.diff_snapshot(None, ACTIVE_FACTS) == ["no previous snapshot; baseline established"]
    changes = module.diff_snapshot({"reward_cap": "50,000"}, {"reward_cap": "10,000"})
    assert any("reward_cap" in c for c in changes)


def test_diff_ignores_volatile_fields():
    module = _load()
    assert module.diff_snapshot({"page_bytes": 100}, {"page_bytes": 999}) == []
