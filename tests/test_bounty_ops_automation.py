"""Regression tests for the bounty-operations automation (mission section 10).

The automation must never run active testing unless it can first re-verify the
official program scope. These tests pin the fail-closed behaviour without
touching the network or running Foundry.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_AUTOMATION = Path(__file__).resolve().parents[1] / "automations" / "twyne-bounty-ops" / "main.py"


def _load():
    spec = importlib.util.spec_from_file_location("bh_bounty_ops", _AUTOMATION)
    module = importlib.util.module_from_spec(spec)
    sys.modules["bh_bounty_ops"] = module
    spec.loader.exec_module(module)
    return module


def test_scope_markers_present_in_recorded_evidence():
    module = _load()
    # The recorded evidence page (git-ignored, present in this workspace) must
    # contain the markers the live check depends on.
    evidence = (
        Path(__file__).resolve().parents[1]
        / "research" / "private" / "authz" / "evidence"
        / "immunefi-twyne-information-2026-11-10.html"
    )
    if not evidence.exists():
        pytest.skip("recorded scope evidence not present in this workspace")
    body = evidence.read_text(encoding="utf-8", errors="ignore")
    for marker in module.EXPECTED_MARKERS:
        assert marker in body, f"recorded scope page is missing marker {marker!r}"


def test_fails_closed_when_scope_cannot_be_verified(monkeypatch, capsys):
    module = _load()
    monkeypatch.setattr(sys, "argv", ["main.py"])

    def _boom(*_a, **_k):
        raise OSError("network down")

    monkeypatch.setattr(module.urllib.request, "urlopen", _boom)

    ran = {"campaign": False}

    def _should_not_run():
        ran["campaign"] = True
        return {"status": "COMPLETED"}

    monkeypatch.setattr(module, "run_campaign", _should_not_run)

    rc = module.main()
    assert rc == 2, "unverified scope must stop the run with a non-zero code"
    assert ran["campaign"] is False, "no active testing may run without a verified scope"
    assert "scope fetch failed" in capsys.readouterr().out


def test_dry_run_never_runs_the_campaign(monkeypatch):
    module = _load()
    monkeypatch.setattr(module, "verify_scope", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(sys, "argv", ["main.py", "--dry-run"])

    ran = {"campaign": False}

    def _should_not_run():
        ran["campaign"] = True
        return {"status": "COMPLETED"}

    monkeypatch.setattr(module, "run_campaign", _should_not_run)
    assert module.main() == 0
    assert ran["campaign"] is False
