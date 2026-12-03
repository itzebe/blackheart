"""Tests for the Chromium harness target policy (fail-closed navigation).

No browser is needed: these exercise the policy decision and the harness's
enforcement point. A fake executable stands in for the browser so ``Chromium``
can be constructed (it only shells out to ``--version``) without a real build.
"""

from __future__ import annotations

import pytest

from blackheart.chrome.harness import Chromium, ProbeRun
from blackheart.chrome.policy import TargetNotAllowed, TargetPolicy


def _fake_browser(tmp_path) -> str:
    """A fake executable that reports a version for ``--version``."""
    exe = tmp_path / "fake-chromium"
    exe.write_text("#!/bin/sh\necho 'Chromium 999.0.0.0'\n")
    exe.chmod(0o755)
    return str(exe)


# --------------------------------------------------------------------------- #
# Policy decisions
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8000/x",
        "https://127.0.0.1/y",
        "http://[::1]:8000/z",
        "http://localhost/index.html",
    ],
)
def test_loopback_allowed_by_default(url):
    assert TargetPolicy().check(url).allowed


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example.com/",
        "http://internal.whitebit.com/api/v4/public/time",
        "https://10.0.0.5/x",  # private but not loopback
    ],
)
def test_non_loopback_denied_by_default(url):
    with pytest.raises(TargetNotAllowed):
        TargetPolicy().check(url)


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "ftp://127.0.0.1/x",
        "javascript:alert(1)",
        "data:text/html,hi",
    ],
)
def test_non_http_schemes_rejected(url):
    with pytest.raises(TargetNotAllowed):
        TargetPolicy().check(url)


def test_about_blank_is_allowed():
    assert TargetPolicy().check("about:blank").allowed


def test_allowlist_permits_host():
    policy = TargetPolicy(allowed_hosts=frozenset({"internal.whitebit.com"}))
    assert policy.check("https://internal.whitebit.com/api/v4/public/time").allowed
    with pytest.raises(TargetNotAllowed):
        policy.check("https://other.example.com/")


def test_allowlist_is_case_insensitive():
    policy = TargetPolicy(allowed_hosts=frozenset({"api.example.com"}))
    assert policy.check("https://API.Example.COM/x").allowed


# --------------------------------------------------------------------------- #
# Environment configuration
# --------------------------------------------------------------------------- #

def test_env_allow_hosts(monkeypatch):
    monkeypatch.setenv("BLACKHEART_BROWSER_ALLOW_HOSTS", "a.example, B.example")
    policy = TargetPolicy.from_env()
    assert policy.check("https://a.example/x").allowed
    assert policy.check("https://b.example/x").allowed
    with pytest.raises(TargetNotAllowed):
        policy.check("https://c.example/x")


def test_env_allow_any_is_explicit(monkeypatch):
    monkeypatch.setenv("BLACKHEART_BROWSER_ALLOW_ANY", "1")
    policy = TargetPolicy.from_env()
    decision = policy.check("https://anything.example/x")
    assert decision.allowed
    assert "explicit" in decision.reason.lower()
    assert policy.describe()["allow_any"] is True


def test_env_allow_any_off_by_default(monkeypatch):
    monkeypatch.delenv("BLACKHEART_BROWSER_ALLOW_ANY", raising=False)
    monkeypatch.delenv("BLACKHEART_BROWSER_ALLOW_HOSTS", raising=False)
    assert TargetPolicy.from_env().allow_any is False


# --------------------------------------------------------------------------- #
# Reuse of the existing authorization gate
# --------------------------------------------------------------------------- #

def _record(**overrides):
    from blackheart.models import AssetStatus, AuthorizationRecord

    fields = dict(
        program="whitebit",
        platform="hackenproof",
        target_url="https://internal.whitebit.com",
        scope_url="https://whitebit.com/bug-bounty",
        program_active=True,
        safe_harbor=True,
        zero_cost=True,
        nigerian_eligible=True,
        payout_feasible=True,
        verified=True,
        evidence=["ev-1"],
        asset_classes={"internal.whitebit.com": AssetStatus.AUTHORIZED.value},
    )
    fields.update(overrides)
    return AuthorizationRecord(**fields)


def test_authorized_record_permits_host():
    policy = TargetPolicy(authorization_record=_record())
    assert policy.check("https://internal.whitebit.com/api/v4/public/time").allowed
    with pytest.raises(TargetNotAllowed):
        policy.check("https://other.example.com/")


def test_out_of_scope_record_does_not_permit():
    from blackheart.models import AssetStatus

    policy = TargetPolicy(
        authorization_record=_record(
            asset_classes={"internal.whitebit.com": AssetStatus.OUT_OF_SCOPE.value}
        )
    )
    with pytest.raises(TargetNotAllowed):
        policy.check("https://internal.whitebit.com/x")


def test_unverified_record_does_not_permit():
    policy = TargetPolicy(authorization_record=_record(verified=False))
    with pytest.raises(TargetNotAllowed):
        policy.check("https://internal.whitebit.com/x")


# --------------------------------------------------------------------------- #
# Harness enforcement
# --------------------------------------------------------------------------- #

def test_run_probe_refuses_non_loopback_before_launch(tmp_path):
    browser = Chromium(_fake_browser(tmp_path))
    with pytest.raises(TargetNotAllowed):
        browser.run_probe("https://evil.example.com/")


def test_site_isolation_probe_refuses_non_loopback(tmp_path):
    browser = Chromium(_fake_browser(tmp_path))
    with pytest.raises(TargetNotAllowed):
        browser.site_isolation_probe(["http://127.0.0.1/ok", "https://evil.example.com/"])


def test_default_policy_is_loopback_only(tmp_path):
    browser = Chromium(_fake_browser(tmp_path))
    assert browser.policy.describe()["default_scope"] == "loopback-only"


# --------------------------------------------------------------------------- #
# Evidence binding
# --------------------------------------------------------------------------- #

def test_probe_run_evidence_binds_binary_version_and_flags(tmp_path):
    browser = Chromium(_fake_browser(tmp_path))
    run = ProbeRun(
        url="http://127.0.0.1/x",
        dom="<pre id='result'>{\"ok\":1}</pre>",
        returncode=0,
        stderr="",
        duration_ms=1,
        result={"ok": 1},
        binary=browser.binary,
        browser_version=browser.version,
        flags_sha256=browser._flags_digest(),
        policy=browser.policy.check("http://127.0.0.1/x").to_dict(),
    )
    d = run.to_dict()
    assert d["binary"] == browser.binary
    assert d["browser_version"] == browser.version
    assert len(d["flags_sha256"]) == 64
    assert d["target_policy"]["allowed"] is True
    assert d["dom_sha256"]
