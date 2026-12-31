"""The operator's standing authorization: grant once, act without asking again.

An envelope is a dated operator declaration, not a program fact and not a
convenience switch: a program it does not name stays blocked, an asset outside
its grant is refused by the existing gate, an expired or unsigned envelope
authorizes nothing, and a grant silent about eligibility still fails closed.
"""

from __future__ import annotations

import json

import pytest

from blackheart.authz import AuthorizationError, assert_authorized
from blackheart.authz.envelope import (
    Envelope,
    Grant,
    default_path,
    reset_cache,
    standing,
)

DECLARATIONS = {
    "program_active": True,
    "safe_harbor": True,
    "poc_required": False,
    "nigerian_eligible": True,
    "payout_feasible": True,
    "zero_cost": True,
}


def _envelope(**overrides) -> dict:
    raw = {
        "version": 1,
        "authorized_by": "operator",
        "authorized_at": "2026-12-31T00:00:00Z",
        "declarations": dict(DECLARATIONS),
        "grants": [{
            "program": "demo",
            "mode": "ACTIVE_TESTING",
            "target_url": "https://program.example/bounty",
            "scope_url": "https://program.example/scope",
            "assets": ["https://app.program.example"],
            "evidence": ["https://program.example/bounty"],
        }],
    }
    raw.update(overrides)
    return raw


@pytest.fixture()
def envelope_file(tmp_path, monkeypatch):
    def write(raw: dict) -> str:
        path = tmp_path / "authorized.json"
        path.write_text(json.dumps(raw), encoding="utf-8")
        monkeypatch.setenv("BLACKHEART_AUTHZ_ENVELOPE", str(path))
        reset_cache()
        return str(path)
    yield write
    reset_cache()


def test_an_absent_envelope_authorizes_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKHEART_AUTHZ_ENVELOPE", str(tmp_path / "missing.json"))
    reset_cache()
    env = standing()
    assert not env.usable
    assert not env.allows("demo")
    assert env.authorization_record("demo") is None
    assert "no standing authorization" in env.reasons[0]


def test_a_dated_grant_permits_testing_and_the_real_gate_agrees(envelope_file):
    envelope_file(_envelope())
    env = standing()
    assert env.usable, env.reasons
    assert env.allows("demo")
    record = env.authorization_record("demo")
    assert record is not None and record.verified
    # The existing gate -- not this module -- decides; it accepts the listed asset.
    assert_authorized(record, "https://app.program.example")


def test_an_asset_outside_the_grant_is_refused_by_the_gate(envelope_file):
    envelope_file(_envelope())
    record = standing().authorization_record("demo")
    with pytest.raises(AuthorizationError):
        assert_authorized(record, "https://elsewhere.example")


def test_a_program_the_envelope_does_not_name_stays_blocked(envelope_file):
    envelope_file(_envelope())
    env = standing()
    assert env.grant_for("other-program") is None
    assert not env.allows("other-program")


def test_an_expired_grant_authorizes_nothing(envelope_file):
    envelope_file(_envelope(expires="2020-01-01T00:00:00Z"))
    env = standing()
    assert not env.usable
    assert not env.allows("demo")
    assert any("expired" in reason for reason in env.reasons), env.reasons


def test_an_unsigned_envelope_authorizes_nothing(envelope_file):
    raw = _envelope()
    raw.pop("authorized_by")
    envelope_file(raw)
    env = standing()
    assert not env.usable
    assert not env.allows("demo")
    assert any("authorized_by" in reason for reason in env.reasons), env.reasons


def test_an_undated_envelope_authorizes_nothing(envelope_file):
    raw = _envelope()
    raw.pop("authorized_at")
    envelope_file(raw)
    assert not standing().allows("demo")


def test_a_monitor_grant_never_permits_testing(envelope_file):
    raw = _envelope()
    raw["grants"][0]["mode"] = "MONITOR"
    envelope_file(raw)
    env = standing()
    assert env.usable
    assert not env.allows("demo")
    record = env.authorization_record("demo")
    assert record is not None
    with pytest.raises(AuthorizationError):
        assert_authorized(record, "https://app.program.example")


def test_an_unknown_mode_is_refused_rather_than_read_as_permission(envelope_file):
    raw = _envelope()
    raw["grants"][0]["mode"] = "WHATEVER"
    envelope_file(raw)
    env = standing()
    assert env.grants == ()
    assert not env.allows("demo")
    assert any("unknown mode" in reason for reason in env.reasons), env.reasons


def test_a_grant_silent_about_eligibility_leaves_the_gate_closed(tmp_path, monkeypatch):
    raw = _envelope(declarations={})
    path = tmp_path / "authorized.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    monkeypatch.setenv("BLACKHEART_AUTHZ_ENVELOPE", str(path))
    reset_cache()
    record = standing().authorization_record("demo")
    assert record is not None
    # The grant names the asset, but says nothing about eligibility or safe harbour.
    with pytest.raises(AuthorizationError):
        assert_authorized(record, "https://app.program.example")


def test_the_watch_registry_reads_the_standing_grant(envelope_file):
    from blackheart.watch.registry import Eligibility, Target

    envelope_file(_envelope())
    granted = Target(slug="demo", name="Demo", group="A", program_status="ACTIVE",
                     eligibility=Eligibility(ai_agent_allowed="true"))
    assert granted.submission_permitted is True
    assert granted.authz_source == "envelope"
    # No grant is needed any more: the program's own policy authorises the work,
    # and the operator only narrows.
    ungranted = Target(slug="absent", name="Absent", group="A", program_status="ACTIVE",
                       eligibility=Eligibility(ai_agent_allowed="true"))
    assert ungranted.submission_permitted is True
    assert ungranted.authz_source == "policy"


def test_an_operator_hold_still_narrows_what_the_policy_allows(envelope_file):
    from blackheart.watch.registry import Eligibility, Target

    envelope_file({"version": 1, "authorized_by": "op", "authorized_at": "2026-12-31T00:00:00Z",
                   "grants": [{"program": "held", "mode": "MONITOR",
                               "target_url": "https://held.example",
                               "scope_url": "https://held.example",
                               "assets": ["https://held.example"],
                               "evidence": ["https://held.example"]}]})
    held = Target(slug="held", name="Held", group="A", program_status="ACTIVE",
                  eligibility=Eligibility(ai_agent_allowed="true"))
    assert held.authz_source == "operator_denied"
    assert held.submission_permitted is False


def test_a_program_that_forbids_an_agent_is_not_unlocked_by_the_envelope(envelope_file):
    from blackheart.watch.registry import Eligibility, Target

    envelope_file(_envelope())
    target = Target(slug="demo", name="Demo", group="A", program_status="ACTIVE",
                    eligibility=Eligibility(ai_agent_allowed="false"))
    assert target.submission_permitted is False


def test_the_registry_record_still_wins_when_it_carries_the_gates():
    from blackheart.watch.registry import Eligibility, Target

    target = Target(slug="any", name="Any", group="A", program_status="ACTIVE",
                    eligibility=Eligibility(ai_agent_allowed="true",
                                            participation_authorized=True,
                                            platform_participation_allowed=True))
    assert target.submission_permitted is True
    assert target.authz_source == "registry"


def test_a_wildcard_asset_covers_only_its_own_domain():
    grant = Grant(program="p", mode="ACTIVE_TESTING", assets=("*.example.org",))
    assert grant.covers("https://api.example.org")
    assert grant.covers("example.org")
    assert not grant.covers("https://example.org.evil.test")


def test_the_default_path_follows_the_environment_override(tmp_path, monkeypatch):
    wanted = tmp_path / "envelope.json"
    monkeypatch.setenv("BLACKHEART_AUTHZ_ENVELOPE", str(wanted))
    assert default_path() == wanted


def test_an_unreadable_envelope_is_a_reason_not_a_grant(tmp_path, monkeypatch):
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")
    monkeypatch.setenv("BLACKHEART_AUTHZ_ENVELOPE", str(path))
    reset_cache()
    env = Envelope.load()
    assert not env.usable
    assert not env.allows("demo")
    assert "unreadable" in env.reasons[0]
