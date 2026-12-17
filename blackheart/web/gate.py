"""Shared gate for the web prober and crawler.

One scope gate, one private-host guard, one read-only GET that never follows a
redirect (so an open redirect stays observable). Both the prober and the crawler
call these, so an out-of-scope or private destination is refused in one place.
"""

from __future__ import annotations

import ipaddress
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional

from ..authz import assert_authorized
from ..models import AuthorizationRecord


def is_private_host(host: str) -> bool:
    if not host:
        return True
    if host in {"localhost", "localhost.localdomain"}:
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local


def authorize(record: Optional[AuthorizationRecord], url: str, allow_private: bool) -> None:
    """The scope gate. An out-of-scope or private destination raises before any request."""
    if record is None:
        raise ValueError("no authorization record supplied; refusing to probe")
    assert_authorized(record, url)
    host = urllib.parse.urlsplit(url).hostname or ""
    if not allow_private and is_private_host(host):
        raise ValueError(
            f"refusing to probe private host {host!r} without allow_private=True"
        )


def get(url: str, headers: Optional[dict] = None, timeout: float = 10.0):
    """One read-only GET. Redirects are NOT followed (an open redirect is the signal)."""
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, method="GET", headers=headers or {})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read(65536)
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, b""
    except Exception as exc:  # noqa: BLE001 - a probe reports, it never raises
        return 0, {}, f"__error__:{type(exc).__name__}: {exc}".encode()


def with_param(base: str, param: str, value: str) -> str:
    parts = urllib.parse.urlsplit(base)
    query = [(k, v) for (k, v) in urllib.parse.parse_qsl(parts.query, keep_blank_values=True) if k != param]
    query.append((param, value))
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(query), parts.fragment)
    )
