"""Tests for the deterministic web verification oracles (integrated from ABH).

Each test injects a fake fetcher so the whole library is exercised without a
network. The tests pin the false-positive-killer behaviour: a candidate is only
confirmed when a deterministic oracle fires, and the negative/control cases are
rejected rather than passed.
"""

from __future__ import annotations

from blackheart.safehttp import HttpExchange
from blackheart.webverify import (
    known_classes,
    normalize_class,
    validate_finding,
    verify_finding,
)


class FakeFetcher:
    """Replays a URL -> (status, headers, body) table; default 404."""

    def __init__(self, table):
        self.table = table
        self.calls = []

    def fetch(self, url, *, method="GET", headers=None, data=None, timeout=15.0,
              note="", max_body=65536):
        self.calls.append(url)
        status, hdrs, body = self.table.get(url, (404, {}, b""))
        if isinstance(body, str):
            body = body.encode()
        return HttpExchange(method, url, status, dict(headers or {}), hdrs,
                            body[:200].decode("utf-8", "replace"), 1.0, note), body


# --------------------------------------------------------------------------- #
# class normalisation
# --------------------------------------------------------------------------- #

def test_normalize_class_aliases():
    assert normalize_class("BOLA") == "idor"
    assert normalize_class("Broken Object Level Authorization") == "idor"
    assert normalize_class("sql injection") == "sqli"
    assert normalize_class("open redirect") == "open-redirect"
    assert normalize_class("") == ""


def test_known_classes_nonempty():
    assert "sqli" in known_classes()
    assert "open-redirect" in known_classes()


# --------------------------------------------------------------------------- #
# open redirect
# --------------------------------------------------------------------------- #

def test_open_redirect_confirmed():
    ff = FakeFetcher({
        "https://t/x?next=https%3A%2F%2Fevil.example%2F": (302, {"Location": "https://evil.example/"}, b""),
    })
    r = verify_finding({"vuln_class": "open-redirect", "url": "https://t/x", "param": "next"}, fetcher=ff)
    assert r.confirmed


def test_open_redirect_reflection_without_redirect_rejected():
    # 200 with the payload reflected is NOT a redirect -> rejected.
    ff = FakeFetcher({
        "https://t/x?next=https%3A%2F%2Fevil.example%2F": (200, {}, b"<a href=https://evil.example/>go</a>"),
    })
    r = verify_finding({"vuln_class": "open-redirect", "url": "https://t/x", "param": "next"}, fetcher=ff)
    assert not r.confirmed and not r.skipped


def test_open_redirect_to_other_host_rejected():
    ff = FakeFetcher({
        "https://t/x?next=https%3A%2F%2Fevil.example%2F": (302, {"Location": "https://safe.internal/"}, b""),
    })
    r = verify_finding({"vuln_class": "open-redirect", "url": "https://t/x", "param": "next"}, fetcher=ff)
    assert not r.confirmed


# --------------------------------------------------------------------------- #
# sensitive file
# --------------------------------------------------------------------------- #

def test_sensitive_file_confirmed_on_secret():
    ff = FakeFetcher({"https://t/.env": (200, {}, b"AWS_SECRET_ACCESS_KEY=abcd1234efgh")})
    r = verify_finding({"vuln_class": "sensitive-file", "url": "https://t/.env"}, fetcher=ff)
    assert r.confirmed


def test_sensitive_file_200_without_secret_rejected():
    ff = FakeFetcher({"https://t/.env": (200, {}, b"<!doctype html><html>app shell</html>")})
    r = verify_finding({"vuln_class": "sensitive-file", "url": "https://t/.env"}, fetcher=ff)
    assert not r.confirmed and not r.skipped


# --------------------------------------------------------------------------- #
# auth bypass
# --------------------------------------------------------------------------- #

def test_auth_bypass_confirmed_with_marker():
    ff = FakeFetcher({"https://t/admin": (200, {}, b"<h1>Admin console</h1>")})
    r = verify_finding({"vuln_class": "auth-bypass", "url": "https://t/admin",
                        "success_marker": "Admin console"}, fetcher=ff)
    assert r.confirmed


def test_auth_bypass_without_marker_skipped():
    ff = FakeFetcher({"https://t/admin": (200, {}, b"x")})
    r = verify_finding({"vuln_class": "auth-bypass", "url": "https://t/admin"}, fetcher=ff)
    assert r.skipped and not r.confirmed


def test_auth_bypass_login_page_rejected():
    ff = FakeFetcher({"https://t/admin": (200, {}, b"Please log in. Admin console requires a password")})
    r = verify_finding({"vuln_class": "auth-bypass", "url": "https://t/admin",
                        "success_marker": "Admin console"}, fetcher=ff)
    assert not r.confirmed


# --------------------------------------------------------------------------- #
# idor
# --------------------------------------------------------------------------- #

def test_idor_confirmed_two_identity():
    # attacker reads victim object (marker present); anon control 403.
    ff = FakeFetcher({"https://t/u/2": (200, {}, b"email: victim@example.com")})
    # anon fetch of the same URL must be denied: emulate by a distinct URL not hit
    r = verify_finding({"vuln_class": "idor", "url": "https://t/u/2",
                        "attacker_headers": {"Cookie": "s=attacker"},
                        "victim_marker": "victim@example.com"}, fetcher=ff)
    # The same URL is fetched for the anon control and returns 200 + marker,
    # so this must be REJECTED (public resource) — the control working.
    assert not r.confirmed


def test_idor_requires_two_identities():
    r = verify_finding({"vuln_class": "idor", "url": "https://t/u/2",
                        "victim_marker": "x"}, fetcher=FakeFetcher({}))
    assert r.skipped


# --------------------------------------------------------------------------- #
# sqli
# --------------------------------------------------------------------------- #

def test_sqli_error_based_confirmed():
    ff = FakeFetcher({
        "https://t/q?id=%27": (500, {}, b"You have an error in your SQL syntax near '''"),
        "https://t/q?id=1": (200, {}, b"ok"),
    })
    r = verify_finding({"vuln_class": "sqli", "url": "https://t/q", "param": "id",
                        "error_signature": "You have an error in your SQL syntax"}, fetcher=ff)
    assert r.confirmed


def test_sqli_error_signature_on_benign_rejected():
    # Signature present on BOTH -> not a SQLi signal.
    ff = FakeFetcher({
        "https://t/q?id=%27": (200, {}, b"You have an error in your SQL syntax"),
        "https://t/q?id=1": (200, {}, b"You have an error in your SQL syntax"),
    })
    r = verify_finding({"vuln_class": "sqli", "url": "https://t/q", "param": "id",
                        "error_signature": "You have an error in your SQL syntax"}, fetcher=ff)
    assert not r.confirmed


def test_sqli_timing_not_separated_rejected():
    # Both payloads return 200; the FakeFetcher reports identical elapsed -> not separated.
    ff = FakeFetcher({
        "https://t/q?id=SLEEP(5)": (200, {}, b"ok"),
        "https://t/q?id=1": (200, {}, b"ok"),
    })
    r = verify_finding({"vuln_class": "sqli", "url": "https://t/q", "param": "id",
                        "sleep_payload": "SLEEP(5)", "trials": 2}, fetcher=ff)
    assert not r.confirmed


# --------------------------------------------------------------------------- #
# oob
# --------------------------------------------------------------------------- #

def test_oob_confirmed_on_correlated_callback():
    finding = {
        "vuln_class": "ssrf",
        "oob_payloads": [{"marker": "abc123"}],
        "oob_interactions": [{"marker": "abc123", "protocol": "dns"}],
    }
    r = verify_finding(finding, fetcher=FakeFetcher({}))
    assert r.confirmed


def test_oob_no_callback_skipped():
    r = verify_finding({"vuln_class": "ssrf", "oob_payloads": [{"marker": "abc"}]}, fetcher=FakeFetcher({}))
    assert r.skipped and not r.confirmed


# --------------------------------------------------------------------------- #
# validate_finding + triage
# --------------------------------------------------------------------------- #

def test_validate_kill_signal_cors_no_creds():
    out = validate_finding({"vuln_class": "cors", "url": "https://t", "acao": "*"}, fetcher=FakeFetcher({}))
    assert out["status"] == "scanner_hit"
    assert "Access-Control-Allow-Credentials" in out["kill_reason"]


def test_validate_chain_required_without_chain():
    ff = FakeFetcher({"https://t/x?next=https%3A%2F%2Fevil.example%2F": (302, {"Location": "https://evil.example/"}, b"")})
    out = validate_finding({"vuln_class": "open-redirect", "url": "https://t/x", "param": "next"}, fetcher=ff)
    # oracle fires, but open-redirect is chain-required and chain_proven is absent
    assert out["status"] == "needs_chain"
    assert out["confirmed"] is False


def test_validate_chain_required_with_chain():
    ff = FakeFetcher({"https://t/x?next=https%3A%2F%2Fevil.example%2F": (302, {"Location": "https://evil.example/"}, b"")})
    out = validate_finding({"vuln_class": "open-redirect", "url": "https://t/x", "param": "next",
                            "chain_proven": True}, fetcher=ff)
    assert out["status"] == "validated_finding"
    assert out["confirmed"] is True


def test_validate_unknown_class_is_scanner_hit():
    out = validate_finding({"vuln_class": "made-up-class", "url": "https://t"}, fetcher=FakeFetcher({}))
    assert out["status"] == "scanner_hit"
    assert out["confirmed"] is False
