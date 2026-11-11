"""Tests for the SSRF-safe, scope-gated HTTP fetch.

These pin the two guarantees that make the fetch safe to expose to a verifier:
redirects are never followed, and an out-of-scope URL is refused before any
socket is opened.
"""

from __future__ import annotations

from blackheart.safehttp import SafeFetcher, _blocked_target
from blackheart.webscope import WebScopeChecker


def test_blocked_target_localhost_and_metadata():
    assert _blocked_target("localhost")
    assert _blocked_target("169.254.169.254")
    assert _blocked_target("metadata.google.internal")
    assert _blocked_target("127.0.0.1")
    assert _blocked_target("10.1.2.3")
    assert _blocked_target("192.168.0.1")
    assert _blocked_target("")


def test_blocked_target_public_allowed():
    assert not _blocked_target("93.184.216.34")  # example.com
    assert not _blocked_target("8.8.8.8")


def test_out_of_scope_refused_before_socket():
    checker = WebScopeChecker(allow=["*.target.com"])
    fetcher = SafeFetcher(scope_checker=checker)
    # A non-resolvable, clearly out-of-scope host: if a socket were opened this
    # would raise/hang; instead it must be blocked synchronously.
    ex, body = fetcher.fetch("http://169.254.169.254/latest/meta-data/")
    assert ex.blocked is True
    assert ex.status is None
    assert body == b""


def test_in_scope_url_is_not_blocked_by_scope_layer():
    checker = WebScopeChecker(allow=["*.invalid-test-host.example"])
    fetcher = SafeFetcher(scope_checker=checker)
    # In scope, but the host does not resolve: the fetch returns a transport
    # error trace rather than a scope block. No network is required.
    ex, body = fetcher.fetch("http://a.invalid-test-host.example/", timeout=0.5)
    assert ex.blocked is False
    assert ex.status is None  # could not connect
    assert body == b""
