"""Tests for the deterministic web scope checker (integrated from ABH).

These pin the fail-closed behaviour: anything malformed, ambiguous or
unrecognised is OUT OF SCOPE, and anchored matching prevents subdomain
confusion.
"""

from __future__ import annotations

import pytest

from blackheart.webscope import (
    WebScopeChecker,
    WebScopeError,
    extract_host_port,
)


def _checker(**kw):
    return WebScopeChecker(**kw)


def test_wildcard_matches_subdomains_not_apex_or_lookalike():
    c = _checker(allow=["*.target.com"])
    assert c.is_in_scope("https://a.target.com/x")
    assert c.is_in_scope("https://a.b.target.com/x")
    # apex is NOT covered by "*.target.com"
    assert not c.is_in_scope("https://target.com/x")
    # subdomain confusion is blocked
    assert not c.is_in_scope("https://evil-target.com")
    assert not c.is_in_scope("https://notarget.com")


def test_exact_host_matches_only_exact():
    c = _checker(allow=["target.com"])
    assert c.is_in_scope("https://target.com/")
    assert not c.is_in_scope("https://sub.target.com/")


def test_port_and_path_constraints_narrow():
    c = _checker(allow=["api.target.com:8443", "target.com/api/"])
    assert c.is_in_scope("https://api.target.com:8443/x")
    assert not c.is_in_scope("https://api.target.com:9000/x")
    assert c.is_in_scope("https://target.com/api/v1")
    assert not c.is_in_scope("https://target.com/apixyz")


def test_exclusion_covers_subdomains():
    c = _checker(allow=["*.target.com"], exclude=["blog.target.com"])
    assert not c.is_in_scope("https://blog.target.com")
    assert not c.is_in_scope("https://cdn.blog.target.com")
    assert c.is_in_scope("https://www.target.com")


def test_ip_and_cidr():
    c = _checker(allow=["10.0.0.0/24", "2001:db8::/32"])
    assert c.is_in_scope("http://10.0.0.5/")
    assert not c.is_in_scope("http://10.0.1.5/")
    assert c.is_in_scope("http://[2001:db8::1]/")
    assert not c.is_in_scope("http://[2001:db9::1]/")


@pytest.mark.parametrize(
    "url",
    [
        "",
        "not a url",
        "ftp://target.com",
        "https://target.com\\@evil.com",  # backslash trick
        "https://target.com\t.evil.com",  # control char
        "http://2130706433/",  # decimal IP encoding
        "http://0x7f.0.0.1/",  # hex IP encoding
        "https://target .com",  # space
    ],
)
def test_fails_closed_on_malformed(url):
    c = _checker(allow=["*.target.com", "target.com", "127.0.0.0/8"])
    assert not c.is_in_scope(url)


def test_public_suffix_wildcard_refused():
    with pytest.raises(WebScopeError):
        _checker(allow=["*.com"])
    with pytest.raises(WebScopeError):
        _checker(allow=["*.co.uk"])


def test_trailing_fqdn_dot_normalised():
    c = _checker(allow=["target.com"])
    assert c.is_in_scope("https://target.com./")


def test_vuln_class_exclusion():
    c = _checker(allow=["*.target.com"], excluded_classes=["dos", "spam"])
    assert not c.is_vuln_class_allowed("dos")
    assert not c.is_vuln_class_allowed("DOS")
    assert c.is_vuln_class_allowed("idor")


def test_explain_attribution():
    c = _checker(allow=["*.target.com"])
    d = c.check("https://api.target.com/x")
    assert d.in_scope and d.matched_rule == "*.target.com"
    assert d.host == "api.target.com"


def test_extract_host_port():
    assert extract_host_port("https://a.target.com:8443/x") == "a.target.com:8443"
    assert extract_host_port("https://a.target.com/x") == "a.target.com"
    assert extract_host_port("not a url") == ""


def test_filter_urls():
    c = _checker(allow=["*.target.com"])
    in_scope, out = c.filter_urls(["https://a.target.com", "https://evil.com"])
    assert in_scope == ["https://a.target.com"]
    assert out == ["https://evil.com"]
