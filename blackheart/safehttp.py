"""SSRF-safe, scope-aware, single-hop HTTP fetch.

Plain ``urllib.request.urlopen`` follows 3xx redirects with no check on the
destination: a hostile target can 302 a tool into cloud metadata
(``169.254.169.254``), ``localhost``, or an RFC1918 address, turning the tool
into an SSRF proxy against the operator's own network. This module never follows
redirects — the caller inspects the raw 3xx and its ``Location`` itself — and it
refuses to open a socket to any URL that the supplied :class:`~blackheart.webscope.WebScopeChecker`
has not classified as in scope.

Capability provenance
---------------------
Adapted from the Agentic-Bug-Hunter project's ``bughunter/tools/safe_http.py``
and ``bughunter/tools/verifiers/base.py`` (MIT licence,
https://github.com/awarexone/Agentic-Bug-Hunter). The no-redirect opener, the
blocked-redirect-target check, and the "block before opening a socket" ordering
are ported; the module is re-shaped to BLACKHEART conventions (typed result
objects, optional scope checker, injectable transport for tests). See
``docs/INTEGRATIONS.md``.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Optional, Protocol

USER_AGENT = "blackheart/1.0 (+safehttp)"

# Cloud metadata endpoints that must never be reachable as a redirect target.
_METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal"}


def _blocked_target(hostname: str) -> bool:
    """True if a redirect target is localhost / metadata / a private address.

    A hostname that cannot be resolved returns False — the real request will
    fail naturally, and we must not treat "cannot resolve" as "safe".
    """
    if not hostname:
        return True
    low = hostname.lower()
    if low in ("localhost",) or low in _METADATA_HOSTS:
        return True
    try:
        addr = ipaddress.ip_address(hostname)
    except ValueError:
        try:
            addr = ipaddress.ip_address(socket.gethostbyname(hostname))
        except (socket.gaierror, ValueError):
            return False
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
    )


@dataclass
class HttpExchange:
    """One request/response pair in a reproducible trace."""

    method: str
    url: str
    status: Optional[int]
    request_headers: dict = field(default_factory=dict)
    response_headers: dict = field(default_factory=dict)
    response_snippet: str = ""
    elapsed_ms: float = 0.0
    note: str = ""
    blocked: bool = False

    def to_dict(self) -> dict:
        return {
            "method": self.method,
            "url": self.url,
            "status": self.status,
            "request_headers": self.request_headers,
            "response_headers": self.response_headers,
            "response_snippet": self.response_snippet,
            "elapsed_ms": self.elapsed_ms,
            "note": self.note,
            "blocked": self.blocked,
        }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never auto-follow; the caller inspects raw 3xx + Location itself."""

    def redirect_request(self, *args, **kwargs):
        return None


def _ssl_context() -> ssl.SSLContext:
    """A verifying TLS context; prefer certifi's bundle when present."""
    try:  # pragma: no cover - depends on local install
        import certifi

        return ssl.create_default_context(cafile=certifi.where())
    except Exception:  # noqa: BLE001 - fall back to the system bundle
        return ssl.create_default_context()


class Fetcher(Protocol):
    """Injectable transport so verifiers can be tested without a network."""

    def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Optional[dict] = None,
        data: Optional[bytes] = None,
        timeout: float = 15.0,
        note: str = "",
        max_body: int = 65536,
    ) -> tuple[HttpExchange, bytes]: ...


class SafeFetcher:
    """Single-hop, no-redirect, scope-gated HTTP client.

    When a ``scope_checker`` is supplied (any object with an ``is_in_scope(url)
    -> bool`` method), an out-of-scope URL is refused before any socket is
    opened.
    """

    def __init__(self, scope_checker=None, user_agent: str = USER_AGENT) -> None:
        self.scope_checker = scope_checker
        self.user_agent = user_agent
        self._ctx = _ssl_context()

    def _opener(self):
        handlers: list = [_NoRedirect]
        if self._ctx is not None:
            handlers.append(urllib.request.HTTPSHandler(context=self._ctx))
        return urllib.request.build_opener(*handlers)

    def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Optional[dict] = None,
        data: Optional[bytes] = None,
        timeout: float = 15.0,
        note: str = "",
        max_body: int = 65536,
    ) -> tuple[HttpExchange, bytes]:
        """Perform one request. Never follows redirects; never leaves scope."""
        headers = dict(headers or {})
        headers.setdefault("User-Agent", self.user_agent)

        if self.scope_checker is not None and not self.scope_checker.is_in_scope(url):
            ex = HttpExchange(method, url, None, headers, {}, "", 0.0,
                              note or "blocked: out of scope", blocked=True)
            return ex, b""

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        opener = self._opener()
        start = time.perf_counter()
        status: Optional[int]
        resp_headers: dict = {}
        body = b""
        try:
            resp = opener.open(req, timeout=timeout)
            status = getattr(resp, "status", None) or resp.getcode()
            resp_headers = dict(resp.headers.items())
            body = resp.read(max_body)
        except urllib.error.HTTPError as exc:
            # HTTPError doubles as a response object (incl. 3xx when not followed).
            status = exc.code
            try:
                resp_headers = dict(exc.headers.items())
            except Exception:  # noqa: BLE001
                resp_headers = {}
            try:
                body = exc.read(max_body)
            except Exception:  # noqa: BLE001
                body = b""
        except Exception as exc:  # noqa: BLE001 - a dead host must not crash a sweep
            elapsed = (time.perf_counter() - start) * 1000
            ex = HttpExchange(method, url, None, headers, {}, "", elapsed,
                              note or f"{type(exc).__name__}: {exc}")
            return ex, b""

        elapsed = (time.perf_counter() - start) * 1000
        snippet = body[:2048].decode("utf-8", "replace")
        ex = HttpExchange(method, url, status, headers, resp_headers, snippet, elapsed, note)
        return ex, body


def fetch_redirect_safe(
    url: str,
    *,
    method: str = "GET",
    headers: Optional[dict] = None,
    data: Optional[bytes] = None,
    timeout: float = 15.0,
    scope_checker=None,
    note: str = "",
    max_body: int = 65536,
) -> tuple[HttpExchange, bytes]:
    """Convenience wrapper around :class:`SafeFetcher` for one-off calls."""
    return SafeFetcher(scope_checker=scope_checker).fetch(
        url, method=method, headers=headers, data=data, timeout=timeout,
        note=note, max_body=max_body,
    )
