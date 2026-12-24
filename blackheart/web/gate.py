"""Shared gate for the web prober and crawler.

One scope gate, one private-host guard, one HTTP request that never follows a
redirect (so an open redirect stays observable) and one pacer. The prober, the
crawler, the active probes and the tool drivers all call these, so an
out-of-scope or private destination is refused in one place and every outbound
request is paced through the shared :func:`blackheart.noise.paced` governor when
``BLACKHEART_NOISE_PROFILE`` is set -- a live target is a shared resource and
hammering it is a denial of service even when the requests are read-only.
"""

from __future__ import annotations

import ipaddress
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional

from ..authz import assert_authorized
from ..models import AuthorizationRecord
from ..noise import paced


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


# A WAF that blocks urllib's default ``Python-urllib/3.x`` agent answers 403 to
# every probe, so each family reports "not disclosed" over a request the site
# never served -- a false negative that reads as a clean result. The default is
# the same agent a browser sends; a caller-supplied value always wins.
_DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}


def request(
    url: str,
    *,
    method: str = "GET",
    data: Optional[bytes] = None,
    headers: Optional[dict] = None,
    timeout: float = 10.0,
):
    """One HTTP request, paced and never redirect-following.

    The body read is capped so a hostile or broken endpoint cannot exhaust the
    process. A transport failure is returned as ``status 0`` with the error in
    the body: a probe reports, it never raises.
    """
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    merged = dict(_DEFAULT_HEADERS)
    merged.update(headers or {})
    req = urllib.request.Request(url, data=data, method=method, headers=merged)
    host = urllib.parse.urlsplit(url).hostname or ""
    with paced(host) as slot:
        try:
            with opener.open(req, timeout=timeout) as resp:
                status, hdrs, body = resp.status, resp.headers, resp.read(65536)
        except urllib.error.HTTPError as exc:
            status, hdrs = exc.code, exc.headers
            try:
                body = exc.read(65536)
            except Exception:  # noqa: BLE001 - the status is the observation
                body = b""
        except Exception as exc:  # noqa: BLE001 - a probe reports, it never raises
            status, hdrs, body = 0, {}, f"__error__:{type(exc).__name__}: {exc}".encode()
        report = getattr(slot, "report", None)
        if report is not None:
            report(status)
    return status, {k.lower(): v for k, v in (hdrs or {}).items()}, body


def get(url: str, headers: Optional[dict] = None, timeout: float = 10.0):
    """One read-only GET. Redirects are NOT followed (an open redirect is the signal)."""
    return request(url, method="GET", headers=headers, timeout=timeout)


def post(url: str, data: bytes, headers: Optional[dict] = None,
         timeout: float = 10.0):
    """One POST, used only by the active probes behind the active-testing gate."""
    return request(url, method="POST", data=data, headers=headers, timeout=timeout)



def with_param(base: str, param: str, value: str) -> str:
    parts = urllib.parse.urlsplit(base)
    query = [(k, v) for (k, v) in urllib.parse.parse_qsl(parts.query, keep_blank_values=True) if k != param]
    query.append((param, value))
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(query), parts.fragment)
    )
