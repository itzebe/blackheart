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
import gzip
import urllib.request
import zlib
from typing import Optional

from ..authz import assert_authorized
from ..models import AuthorizationRecord
from ..noise import paced

#: The client identifies itself. urllib's default (``Python-urllib/3.x``) is on
#: the banned-agent list of every major edge -- Cloudflare answers it with
#: ``error code: 1010`` -- so an honest label is not cosmetic: without it the
#: edge refuses every request and each refusal reads as a clean negative.
DEFAULT_USER_AGENT = "blackheart-security-research/1.1 (authorized bug-bounty testing)"


def _decompressed(body: bytes, encoding: str) -> bytes:
    """Undo gzip/deflate when a server compresses without being asked.

    A body left compressed is read as text by every caller, which turns each
    link, signature and reflection into a false negative. ``br`` is not stdlib;
    when it arrives undecodable the bytes are returned unchanged so the caller
    records what it actually received rather than a quiet empty page.
    """
    enc = (encoding or "").lower()
    if not body:
        return body
    try:
        if "gzip" in enc:
            return gzip.decompress(body)
        if "deflate" in enc:
            for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
                try:
                    return zlib.decompress(body, wbits)
                except zlib.error:
                    continue
    except (OSError, zlib.error):
        return body
    return body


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
    send = dict(headers or {})
    if not any(k.lower() == "user-agent" for k in send):
        send["User-Agent"] = DEFAULT_USER_AGENT
    # Ask for no compression, and decode it anyway when the server ignores that:
    # S3/CloudFront (measured on jumpseller.com) gzips unconditionally, and a
    # compressed body read as text hides every link, signature and reflection.
    if not any(k.lower() == "accept-encoding" for k in send):
        send["Accept-Encoding"] = "identity"
    req = urllib.request.Request(url, data=data, method=method, headers=send)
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
    out = {k.lower(): v for k, v in (hdrs or {}).items()}
    return status, out, _decompressed(body, out.get("content-encoding", ""))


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
