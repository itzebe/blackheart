"""Regression tests for the authorization gate itself.

The gate is the one control that decides whether BLACKHEART may actively test an
asset, so it has its own dedicated tests. Every case here asserts *fail-closed*
behaviour: the gate must refuse unless it can positively verify authorization.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from blackheart import authz  # noqa: E402


@pytest.fixture(autouse=True)
def isolated_home(monkeypatch):
    d = tempfile.mkdtemp(prefix="bh-authz-")
    monkeypatch.setenv("BLACKHEART_HOME", d)
    yield d


def _program(name, **kw) -> authz.Program:
    p = authz.Program(name=name, **kw)
    authz.save_program(p)
    return p


def _fully_verified(name, **kw) -> authz.Program:
    return _program(name, active=True, safe_harbor=True, zero_cost=True,
                    researcher_eligible=True, payout_available=True, **kw)


def test_blocks_unlisted_asset():
    _fully_verified("p")
    d = authz.gate(authz.load_program("p"), "not-listed")
    assert d.allowed is False
    assert d.classification == authz.UNKNOWN


def test_blocks_unknown_classification():
    p = _fully_verified("p")
    p.assets.append(authz.Asset("u.example", authz.UNKNOWN, "domain"))
    authz.save_program(p)
    assert authz.gate(authz.load_program("p"), "u.example").allowed is False


def test_blocks_out_of_scope():
    p = _fully_verified("p")
    p.assets.append(authz.Asset("x.example", authz.OUT_OF_SCOPE, "domain"))
    authz.save_program(p)
    assert authz.gate(authz.load_program("p"), "x.example").allowed is False


def test_allows_authorized_when_everything_verified():
    p = _fully_verified("p")
    p.assets.append(authz.Asset("ok.example", authz.AUTHORIZED, "domain"))
    authz.save_program(p)
    assert authz.gate(authz.load_program("p"), "ok.example").allowed is True


@pytest.mark.parametrize("flag", ["active", "safe_harbor", "zero_cost",
                                  "researcher_eligible", "payout_available"])
def test_blocks_when_any_program_flag_is_false(flag):
    """An otherwise-authorized asset is blocked if any required flag is unset."""
    p = _program("p", active=True, safe_harbor=True, zero_cost=True,
                 researcher_eligible=True, payout_available=True)
    setattr(p, flag, False)
    p.assets.append(authz.Asset("ok.example", authz.AUTHORIZED, "domain"))
    authz.save_program(p)
    assert authz.gate(authz.load_program("p"), "ok.example").allowed is False


def test_blocks_stale_verification():
    p = _fully_verified("p", verified_at="2000-01-01")
    p.assets.append(authz.Asset("ok.example", authz.AUTHORIZED, "domain"))
    authz.save_program(p)
    assert authz.gate(authz.load_program("p"), "ok.example").allowed is False


def test_blocks_future_dated_verification():
    p = _fully_verified("p", verified_at="2999-01-01")
    p.assets.append(authz.Asset("ok.example", authz.AUTHORIZED, "domain"))
    authz.save_program(p)
    assert authz.gate(authz.load_program("p"), "ok.example").allowed is False


def test_passive_only_allows_passive_but_not_active():
    p = _fully_verified("p")
    p.assets.append(authz.Asset("po.example", authz.PASSIVE_ONLY, "domain"))
    authz.save_program(p)
    prog = authz.load_program("p")
    assert authz.gate(prog, "po.example", action="passive").allowed is True
    assert authz.gate(prog, "po.example", action="active").allowed is False


def test_unknown_action_is_refused():
    p = _fully_verified("p")
    p.assets.append(authz.Asset("ok.example", authz.AUTHORIZED, "domain"))
    authz.save_program(p)
    assert authz.gate(authz.load_program("p"), "ok.example", action="sideways").allowed is False


def test_require_authorization_raises_without_program():
    with pytest.raises(authz.AuthorizationError):
        authz.require_authorization(None, "anything")


def test_require_authorization_raises_when_blocked():
    p = _fully_verified("p")
    p.assets.append(authz.Asset("u.example", authz.UNKNOWN, "domain"))
    authz.save_program(p)
    with pytest.raises(authz.AuthorizationError):
        authz.require_authorization(authz.load_program("p"), "u.example")


def test_require_authorization_returns_decision_when_allowed():
    p = _fully_verified("p")
    p.assets.append(authz.Asset("ok.example", authz.AUTHORIZED, "domain"))
    authz.save_program(p)
    decision = authz.require_authorization(authz.load_program("p"), "ok.example")
    assert decision.allowed is True
