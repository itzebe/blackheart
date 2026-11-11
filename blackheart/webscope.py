"""Deterministic web scope checker — an allow/deny decision for HTTP assets.

BLACKHEART's :mod:`blackheart.authz` gate decides whether an *engagement* may
run active testing at all, keyed on a captured authorization record. This module
answers the narrower, per-request question that matters once active testing is
under way: *is this specific URL/host inside the program's stated allow-list?*

It exists so that no outbound request is ever built without a single, canonical,
fail-closed decision that can be logged and audited. Every decision is
deterministic — no model, no heuristics — and anything empty, malformed,
ambiguous or unrecognised is OUT OF SCOPE, never in scope.

Capability provenance
---------------------
Adapted from the Agentic-Bug-Hunter project's ``bughunter/tools/scope_checker.py``
(MIT licence, https://github.com/awarexone/Agentic-Bug-Hunter). The URL
normalisation, anchored wildcard matching, IP/CIDR handling and public-suffix
guard are ported with the same semantics; the class surface is re-shaped to
BLACKHEART conventions and the CLI is provided by :mod:`blackheart.cli` rather
than a module-level ``main``. See ``docs/INTEGRATIONS.md`` for attribution.

Supported pattern forms (allow and exclude):
  - ``target.com``          exact host
  - ``*.target.com``        any subdomain (NOT the apex, NOT evil-target.com)
  - ``api.target.com:8443`` host + optional port constraint
  - ``target.com/api/``     host + optional path-prefix constraint
  - ``10.0.0.0/24``         IPv4 CIDR range
  - ``10.0.0.5``            single IPv4 (/32)
  - ``2001:db8::/32``       IPv6 CIDR range
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse, urlsplit

# --------------------------------------------------------------------------- #
# Errors and constants
# --------------------------------------------------------------------------- #


class WebScopeError(ValueError):
    """A dangerous or unusable scope configuration.

    Raised at construction time so a misconfigured scope fails loudly at config
    time instead of silently widening (or silently blocking everything) later.
    Subclasses ``ValueError`` so generic ``except ValueError`` sites still catch
    it.
    """


# Public suffixes we refuse to wildcard over. Not the full Public Suffix List —
# a pragmatic guard against the common "*.com" / "*.co.uk" footguns that would
# put an entire TLD in scope.
_PUBLIC_SUFFIXES = {
    "com", "net", "org", "io", "co", "dev", "app", "xyz", "info", "biz", "me",
    "ai", "gov", "edu", "mil", "int", "eu", "us", "uk", "de", "fr", "nl", "ru",
    "cn", "jp", "in", "br", "au", "ca", "es", "it", "se", "no", "fi", "pl",
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
    "co.jp", "co.nz", "com.br", "co.in", "com.cn", "com.mx", "com.tr",
    "co.za", "com.sg", "com.hk", "com.tw",
}

# Post-lowercasing ASCII DNS label charset. Anything outside this (unicode
# homoglyphs, %, spaces, ...) means "not a hostname we can reason about" and is
# rejected -> fail closed.
_HOSTNAME_CHARS = re.compile(r"^[a-z0-9._-]+$")

# Control chars (incl. NUL/CR/LF/TAB), space, DEL/C1 range, and backslash.
# Backslash matters because browsers/curl treat "\" as "/" while urlparse does
# not: "https://target.com\@evil.com" would parse as host target.com here but
# connect to evil.com. Reject the whole URL if any is present.
_FORBIDDEN_URL_CHARS = re.compile(r"[\x00-\x20\x7f-\x9f\\]")

_ALLOWED_SCHEMES = {"http", "https"}

_PORT_RE = re.compile(r"^[0-9]{1,5}$")


# --------------------------------------------------------------------------- #
# Parsing helpers (the single canonical parser every decision goes through)
# --------------------------------------------------------------------------- #


def _try_ip_network(text: str):
    """Return an ``ip_network`` for an IP/CIDR literal, else ``None``.

    ``ipaddress`` rejects anything containing letters, so a domain like
    "target.com" correctly returns None. Wildcards are never IPs.
    """
    if not text or "*" in text:
        return None
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def _is_public_suffix(base: str) -> bool:
    return base in _PUBLIC_SUFFIXES


def _normalize_and_parse(url: str):
    """Canonicalise a URL/host string into a target tuple, or ``None``.

    Returns ``(kind, host, port, path, scheme)`` where ``kind`` is ``"ip"``
    (host is an ipaddress object) or ``"domain"`` (host is a str), or ``None``
    for anything empty, malformed, ambiguous or unsupported. This is the ONE
    parser every scope decision uses.
    """
    if not url or not isinstance(url, str):
        return None

    # Reject URL-level tricks before parsing: backslash, whitespace, controls.
    if _FORBIDDEN_URL_CHARS.search(url):
        return None

    candidate = url if "://" in url else f"https://{url}"

    try:
        parsed = urlsplit(candidate)
        scheme, netloc, path, _, _ = parsed
        # Preserve urlparse path/parameter separation for a stray ";".
        if ";" in path:
            path = urlparse(candidate).path
    except ValueError:
        return None

    if scheme not in _ALLOWED_SCHEMES:
        return None

    path = path or "/"
    if ":" not in netloc and "@" not in netloc and "[" not in netloc:
        # With no authority delimiters, the entire netloc is the host.
        hostname = netloc
        port = None
    else:
        try:
            hostname = parsed.hostname
            port = parsed.port
        except ValueError:
            return None

    if not hostname:
        return None

    host = hostname.lower()

    # Normalise a single trailing FQDN root dot: "target.com." == "target.com".
    if host[-1] == ".":
        host = host[:-1]
    if not host:
        return None

    # IPv6 literals contain ":" (urlparse already stripped the [] brackets).
    if ":" in host:
        try:
            ip = ipaddress.IPv6Address(host)
        except ValueError:
            return None
        return ("ip", ip, port, path, scheme)

    # Try IPv4 before allocating the final label.
    if host[-1].isdecimal():
        try:
            ip = ipaddress.IPv4Address(host)
        except ValueError:
            if host.rpartition(".")[2].isdecimal():
                return None
        else:
            return ("ip", ip, port, path, scheme)

    last = host.rpartition(".")[2]
    # ASCII-only hostname charset gate (defeats unicode homoglyph lookalikes).
    if not _HOSTNAME_CHARS.match(host):
        return None

    if not last or host[0] == "." or ".." in host:
        return None  # empty label: leading/trailing/double dot

    # Hex-prefixed final labels are also ambiguous IP encodings.
    if last.startswith("0x"):
        return None

    return ("domain", host, port, path, scheme)


def _domain_matches(hostname: str, pattern: str) -> bool:
    """Anchored domain matching — prevents subdomain confusion.

    ``*.target.com`` matches sub.target.com and a.b.target.com, but NOT
    target.com and NOT evil-target.com. ``target.com`` matches exactly.
    """
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".target.com"
        return hostname.endswith(suffix) and hostname != suffix[1:]
    return hostname == pattern


def _exclusion_matches(hostname: str, pattern: str) -> bool:
    """Exclusions deny broadly: an exact exclusion covers the host AND its
    subdomains, so excluding ``blog.target.com`` also blocks
    ``cdn.blog.target.com``. A wildcard exclusion keeps the anchored semantics.
    """
    if pattern.startswith("*."):
        return _domain_matches(hostname, pattern)
    return hostname == pattern or hostname.endswith("." + pattern)


def _path_matches(url_path: str, pattern_path: str | None) -> bool:
    """Prefix match with a path-segment boundary (``/api`` != ``/apixyz``).

    A pattern with no path (``None`` or ``"/"``) matches any path.
    """
    if not pattern_path or pattern_path == "/":
        return True
    up = url_path or "/"
    if pattern_path.endswith("/"):
        return up == pattern_path[:-1] or up.startswith(pattern_path)
    return up == pattern_path or up.startswith(pattern_path + "/")


def _parse_pattern(raw: str):
    """Parse one scope pattern into a structured rule, or ``None`` if unusable.

    Raises :class:`WebScopeError` for a dangerous pattern (e.g. a wildcard over a
    public suffix) so the misconfiguration surfaces immediately. An unusable
    allow pattern simply never matches, which fails closed.
    """
    if raw is None:
        return None
    p = raw.strip().lower()
    if not p:
        return None

    # Strip scheme if the user pasted a full URL as a pattern.
    if "://" in p:
        p = p.split("://", 1)[1]

    # IP or CIDR (covers single IPs and ranges, v4/v6) — check before treating
    # "/" as a path separator, since CIDR uses "/".
    net = _try_ip_network(p)
    if net is not None:
        return {"kind": "ip", "raw": raw, "network": net}

    # domain[:port][/path]
    host_port, sep, rest = p.partition("/")
    path = ("/" + rest) if sep else None

    host = host_port
    port: int | None = None
    if ":" in host_port:
        host, _, port_s = host_port.rpartition(":")
        if not _PORT_RE.match(port_s) or int(port_s) > 65535:
            return None
        port = int(port_s)

    host = host.removesuffix(".")

    # A bare IP that arrived with a port or path: route it back to an IP rule,
    # dropping the unsupported port/path rather than storing an inert domain.
    ip_from_host = _try_ip_network(host)
    if ip_from_host is not None:
        return {"kind": "ip", "raw": raw, "network": ip_from_host}

    if host.startswith("*."):
        base = host[2:]
        if not base or "*" in base:
            raise WebScopeError(f"invalid wildcard pattern: {raw!r}")
        if not _HOSTNAME_CHARS.match(base) or "" in base.split("."):
            return None
        if "." not in base:
            raise WebScopeError(
                f"refusing overly broad wildcard {raw!r} — a single-label base "
                f"would match an entire TLD"
            )
        if _is_public_suffix(base):
            raise WebScopeError(
                f"refusing wildcard over public suffix {base!r} in {raw!r} — "
                f"this would put the entire suffix in scope"
            )
    else:
        if "*" in host:
            raise WebScopeError(f"unsupported wildcard placement in {raw!r}")
        if not host or not _HOSTNAME_CHARS.match(host) or "" in host.split("."):
            return None

    return {"kind": "domain", "raw": raw, "host": host, "port": port, "path": path}


def extract_host_port(url: str) -> str:
    """Canonical ``host`` or ``host:port`` for a URL, or ``""`` if unparseable.

    Shared so callers that key on host use the same parser as the scope decision
    instead of a divergent hand-rolled one.
    """
    parsed = _normalize_and_parse(url)
    if parsed is None:
        return ""
    _, host, port, _, _ = parsed
    host_str = str(host)
    return f"{host_str}:{port}" if port is not None else host_str


# --------------------------------------------------------------------------- #
# Decision record
# --------------------------------------------------------------------------- #


@dataclass
class ScopeDecision:
    """A deterministic scope verdict with attribution.

    ``in_scope`` is the decision; ``matched_rule`` and ``reason`` explain it, so
    a reviewer can see exactly which pattern allowed or blocked a request.
    """

    asset: str
    in_scope: bool
    host: str | None = None
    kind: str = "invalid"
    matched_rule: str | None = None
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "asset": self.asset,
            "in_scope": self.in_scope,
            "host": self.host,
            "kind": self.kind,
            "matched_rule": self.matched_rule,
            "reason": self.reason,
        }


# --------------------------------------------------------------------------- #
# The checker
# --------------------------------------------------------------------------- #


@dataclass
class WebScopeChecker:
    """Deterministic allow/deny validator for HTTP assets.

    Construction validates every pattern; a dangerous pattern raises
    :class:`WebScopeError`. ``check`` never raises — it returns a
    :class:`ScopeDecision` that fails closed.
    """

    allow: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    excluded_classes: list[str] = field(default_factory=list)

    _allow_domain_rules: list[dict] = field(default_factory=list, init=False, repr=False)
    _allow_ip_rules: list[dict] = field(default_factory=list, init=False, repr=False)
    _exclude_domain_rules: list[dict] = field(default_factory=list, init=False, repr=False)
    _exclude_ip_rules: list[dict] = field(default_factory=list, init=False, repr=False)

    def __post_init__(self) -> None:
        for raw in self.allow or []:
            rule = _parse_pattern(raw)
            if rule is None:
                continue
            if rule["kind"] == "ip":
                self._allow_ip_rules.append(rule)
            else:
                self._allow_domain_rules.append(rule)

        for raw in self.exclude or []:
            rule = _parse_pattern(raw)
            if rule is None:
                continue
            if rule["kind"] == "ip":
                self._exclude_ip_rules.append(rule)
            else:
                self._exclude_domain_rules.append(rule)

    def check(self, url: str) -> ScopeDecision:
        """Return the deterministic scope decision for ``url`` (fails closed)."""
        parsed = _normalize_and_parse(url)
        if parsed is None:
            return ScopeDecision(
                asset=url,
                in_scope=False,
                kind="invalid",
                reason=(
                    "URL is empty, malformed, or uses an ambiguous/unsupported "
                    "form (bad scheme, encoding trick, or alternate IP encoding) "
                    "— failing closed"
                ),
            )

        kind, host, port, path, scheme = parsed

        if kind == "ip":
            host_str = str(host)
            for rule in self._exclude_ip_rules:
                if host in rule["network"]:
                    return ScopeDecision(url, False, host_str, "ip", rule["raw"],
                                         f"{host_str} is inside excluded range {rule['raw']}")
            for rule in self._allow_ip_rules:
                if host in rule["network"]:
                    return ScopeDecision(url, True, host_str, "ip", rule["raw"],
                                         f"{host_str} is inside in-scope range {rule['raw']}")
            return ScopeDecision(url, False, host_str, "ip", None,
                                 f"{host_str} matches no in-scope IP/CIDR rule")

        for rule in self._exclude_domain_rules:
            if _exclusion_matches(host, rule["host"]):
                return ScopeDecision(url, False, host, "domain", rule["raw"],
                                     f"{host} matches exclusion {rule['raw']}")

        eff_port = port if port is not None else (443 if scheme == "https" else 80)
        for rule in self._allow_domain_rules:
            if not _domain_matches(host, rule["host"]):
                continue
            if rule["port"] is not None and rule["port"] != eff_port:
                continue
            if not _path_matches(path, rule["path"]):
                continue
            return ScopeDecision(url, True, host, "domain", rule["raw"],
                                 f"{host} matches in-scope rule {rule['raw']}")

        return ScopeDecision(url, False, host, "domain", None,
                             f"{host} matches no in-scope rule")

    def is_in_scope(self, url: str) -> bool:
        """True only when the host matches an allow rule and no exclusion.

        False for everything else, including malformed/ambiguous input.
        """
        return self.check(url).in_scope

    def is_vuln_class_allowed(self, vuln_class: str) -> bool:
        """True unless the program excludes this vulnerability class."""
        return vuln_class.lower() not in {c.lower() for c in self.excluded_classes}

    def filter_urls(self, urls: list[str]) -> tuple[list[str], list[str]]:
        """Split a list of URLs into ``(in_scope, out_of_scope)``."""
        in_scope: list[str] = []
        out_of_scope: list[str] = []
        for url in urls:
            (in_scope if self.is_in_scope(url) else out_of_scope).append(url)
        return in_scope, out_of_scope
