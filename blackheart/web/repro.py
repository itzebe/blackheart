"""Re-issue a web lead through a second implementation, and require a control.

A probe observes once, through ``urllib``. This module re-runs the *same*
request through a different HTTP stack -- ``http.client`` or ``curl`` in its own
process -- re-derives the signal from the raw exchange, and then runs the same
request against a control origin that must **not** show it. That is the web form
of the differential the EVM path already runs: the target shows the signal, the
guarded twin does not, and only that pair is a reproduction.

The ceiling is stated, never implied. Two HTTP clients are one semantics family
(``http-client``), so their agreement is ``REPRODUCED`` -- never
``INDEPENDENTLY_VERIFIED``. A browser (``--engine chromium``) executes the page
and observes the built DOM, which *is* a distinct family (``browser-dom``); only
that run can lift a web finding to ``VERIFIED``. A missing browser is
``UNAVAILABLE`` with the reason, never a silent downgrade.

Nothing here promotes a lead to ``CONFIRMED``: that path is
:meth:`blackheart.findings.FindingRecord.confirm` and it still needs evidence, a
named reviewer and a distinct verification.
"""

from __future__ import annotations

import hashlib
import http.client
import re
import shutil
import subprocess
import urllib.parse
from dataclasses import dataclass
from typing import Callable, Optional

from ..models import AuthorizationRecord
from ..semantics import distinct_semantics
from .gate import authorize
from .probe import (
    _CSRF_FIELD,
    _CORS_ORIGIN,
    _EXPOSED_FILES,
    _FORM,
    _FORM_TAG,
    _METHOD,
    _SQL_ERRORS,
    _SSRF_SIGNATURES,
    _XSS_MARKER,
    _XSS_PAYLOAD,
    WebProbeResult,
)

#: The forged host the host-header family sends. One constant, so a probe and
#: its reproduction cannot drift apart.
_HOST_PAYLOAD = "evil.example"

#: kind -> the semantics family its engine reports. ``web-http`` covers the
#: stdlib and curl transports; ``web-browser`` is a browser executing the page.
ENGINE_FAMILY = {
    "raw": "http-client",
    "curl": "http-client",
    "chromium": "browser-dom",
}

Verdict = str
REPRODUCED = "REPRODUCED"
VERIFIED = "VERIFIED"
CONTROL_ALSO_VULNERABLE = "CONTROL_ALSO_VULNERABLE"
NOT_REPRODUCED = "NOT_REPRODUCED"
UNCONTROLLED = "UNCONTROLLED"
NOT_APPLICABLE = "NOT_APPLICABLE"
UNAVAILABLE = "UNAVAILABLE"
BLOCKED = "BLOCKED"

_Fetch = Callable[[str, dict, float], "tuple[int, dict[str, str], bytes]"]


@dataclass
class WebReproduction:
    """One re-run of a web lead, with the control's answer beside it."""

    kind: str
    url: str
    control_url: str
    engine: str
    family: str
    status: int = 0
    target_signal: bool = False
    control_signal: bool = False
    verdict: str = NOT_REPRODUCED
    detail: str = ""
    evidence: str = ""
    body_sha256: str = ""
    #: True only when the re-run used a *different* semantics family than the
    #: probe that produced the lead. A curl re-run is a re-run, not a verification.
    distinct_family: bool = False

    def to_dict(self) -> dict:
        return {
            "kind": self.kind, "url": self.url, "control_url": self.control_url,
            "engine": self.engine, "family": self.family, "status": self.status,
            "target_signal": self.target_signal,
            "control_signal": self.control_signal,
            "verdict": self.verdict, "detail": self.detail,
            "evidence": self.evidence, "body_sha256": self.body_sha256,
            "distinct_family": self.distinct_family,
        }

    @property
    def bound(self) -> bool:
        """A reproduction is *bound* only when a control rejected the same request."""
        return self.verdict in {REPRODUCED, VERIFIED}

    def summary(self) -> str:
        control = self.control_url or "(no control)"
        return (f"{self.verdict:26} {self.kind:22} engine={self.engine} "
                f"control={control}")


# --------------------------------------------------------------------------- #
# Transports. Each returns (status, lower-cased headers, body).
# --------------------------------------------------------------------------- #

def _split_url(url: str) -> tuple[str, str, str]:
    parts = urllib.parse.urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return parts.scheme or "http", parts.netloc, path


def fetch_raw(url: str, headers: dict, timeout: float = 10.0):
    """The stdlib transport: ``http.client``, which never follows a redirect."""
    scheme, netloc, path = _split_url(url)
    cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    conn = cls(netloc, timeout=timeout)
    try:
        conn.request("GET", path, headers=headers or {})
        resp = conn.getresponse()
        body = resp.read(65536)
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, body
    finally:
        conn.close()


_CURL_STATUS = re.compile(rb"^HTTP/\d(?:\.\d)?\s+(\d{3})")


def fetch_curl(url: str, headers: dict, timeout: float = 10.0):
    """The curl transport: a separate process with its own TLS stack."""
    curl = shutil.which("curl")
    if not curl:
        raise FileNotFoundError("curl is not installed")
    args = [curl, "-sS", "-i", "--max-time", str(int(timeout)),
            "--proto", "=http,https"]
    for name, value in (headers or {}).items():
        args += ["-H", f"{name}: {value}"]
    args.append(url)
    out = subprocess.run(args, capture_output=True, timeout=int(timeout) + 5,
                         check=False).stdout
    head, _, body = out.partition(b"\r\n\r\n")
    if not _:
        head, _, body = out.partition(b"\n\n")
    lines = head.replace(b"\r\n", b"\n").split(b"\n")
    match = _CURL_STATUS.match(lines[0]) if lines else None
    if not match:
        raise RuntimeError(f"curl returned no HTTP status for {url}")
    parsed: dict[str, str] = {}
    for line in lines[1:]:
        if b":" in line:
            name, _, value = line.partition(b":")
            parsed[name.decode("latin-1").strip().lower()] = value.decode(
                "latin-1").strip()
    return int(match.group(1)), parsed, body


def fetch_chromium(url: str, headers: dict, timeout: float = 20.0,
                   binary: str = "") -> str:
    """A headless browser's rendered DOM, which is what a victim's page becomes.

    ``--dump-dom`` prints the DOM after scripts run, so a payload that a client
    script writes into the page is observable here and nowhere else.
    """
    from .js_runtime import chromium_path, chromium_ready

    exe = binary or chromium_path() or ""
    if not exe:
        raise FileNotFoundError("no chromium/chrome binary found")
    ready, why = chromium_ready(exe)
    if not ready:
        raise FileNotFoundError(f"no usable browser: {why}")
    args = [exe, "--headless=new", "--disable-gpu", "--no-sandbox",
            "--disable-dev-shm-usage", "--virtual-time-budget=3000",
            "--dump-dom", url]
    proc = subprocess.run(args, capture_output=True, timeout=int(timeout) + 10,
                          check=False)
    dom = proc.stdout.decode("utf-8", "replace")
    if not dom.strip():
        raise RuntimeError(f"the browser produced no DOM ({proc.returncode})")
    return dom


# --------------------------------------------------------------------------- #
# The signal, re-derived from a raw exchange. Never reads a probe's verdict.
# --------------------------------------------------------------------------- #

def _value_of(url: str, param: str) -> str:
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    return (query.get(param) or [""])[0]


def _sql_differential(fetch: _Fetch, url: str, headers: dict, timeout: float,
                      param: str) -> tuple[bool, str]:
    _s, _h, t_body = fetch(_replace_param(url, param, "blk9c1f' AND '1'='1"),
                           headers, timeout)
    _s2, _h2, f_body = fetch(_replace_param(url, param, "blk9c1f' AND '1'='2"),
                             headers, timeout)
    if t_body != f_body:
        return True, "the true/false predicate changed the response"
    return False, "no database error and no predicate differential"


def _replace_param(url: str, param: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    pairs = [(k, v) for k, v in urllib.parse.parse_qsl(parts.query,
                                                       keep_blank_values=True)
             if k != param]
    pairs.append((param, value))
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path,
                                    urllib.parse.urlencode(pairs), parts.fragment))


def signal_for(kind: str, fetch: _Fetch, url: str, *, param: str = "q",
               timeout: float = 10.0,
               browser: bool = False) -> tuple[bool, str, bytes]:
    """Re-derive one family's signal from a fresh exchange.

    Returns ``(signal, detail, body)``. The predicate is the class definition
    (the same signature the probe uses) applied to a *new* response, so an
    agreement is evidence the response is stable, not that the probe's own
    boolean was copied.
    """
    payload = _value_of(url, param)

    if kind == "reflected-xss":
        _s, _h, body = fetch(url, {}, timeout)
        text = body.decode("utf-8", "replace")
        marker = payload or _XSS_PAYLOAD
        if browser:
            # A browser serialises what it *parsed*: an injected ``<svg>`` becomes
            # an element, while an escaped payload stays ``&lt;svg``. Only the
            # element is executable, so that is the signal -- and it is why a
            # browser is a different family from a byte comparison.
            hit = re.search(re.escape(_XSS_MARKER) + r"\s*<", text) is not None
            return (hit,
                    "the payload was parsed into markup (an element was created)"
                    if hit else "the payload stayed escaped text in the DOM", body)
        return (marker in text,
                "the payload is in the response unescaped" if marker in text
                else "the payload is not reflected unescaped", body)

    if kind == "open-redirect":
        status, headers, body = fetch(url, {}, timeout)
        location = headers.get("location", "")
        hit = 300 <= status < 400 and "evil.example" in location
        return hit, f"Location: {location!r}", body

    if kind == "cors-credentials":
        _s, headers, body = fetch(url, {"Origin": _CORS_ORIGIN}, timeout)
        allow_origin = headers.get("access-control-allow-origin", "")
        allow_creds = headers.get("access-control-allow-credentials", "").lower()
        hit = allow_origin == _CORS_ORIGIN and allow_creds == "true"
        return (hit,
                f"allow-origin={allow_origin!r} allow-credentials={allow_creds!r}",
                body)

    if kind == "sql-injection":
        _s, _h, body = fetch(url, {}, timeout)
        match = _SQL_ERRORS.search(body.decode("utf-8", "replace"))
        if match:
            return True, f"database error: {match.group(0)!r}", body
        hit, detail = _sql_differential(fetch, url, {}, timeout, param)
        return hit, detail, body

    if kind == "ssrf":
        _s, _h, body = fetch(url, {}, timeout)
        match = _SSRF_SIGNATURES.search(body.decode("utf-8", "replace"))
        if match:
            return True, f"metadata signature: {match.group(0)!r}", body
        return False, "no metadata signature in the response", body

    if kind == "exposed-file":
        path = urllib.parse.urlsplit(url).path
        signature = next((sig for p, sig, _l in _EXPOSED_FILES if p == path), b"")
        status, _h, body = fetch(url, {}, timeout)
        hit = status == 200 and bool(signature) and signature in body
        return (hit,
                f"HTTP {status}, signature "
                f"{signature.decode('ascii', 'replace')!r}", body)

    if kind == "host-header-injection":
        _s, headers, body = fetch(
            url, {"Host": _HOST_PAYLOAD, "X-Forwarded-Host": _HOST_PAYLOAD}, timeout)
        text = body.decode("utf-8", "replace")
        location = headers.get("location", "")
        hit = _HOST_PAYLOAD in text or _HOST_PAYLOAD in location
        return hit, (f"forged host reflected ({location or text[:120]!r})" if hit
                     else "forged host not reflected"), body

    if kind == "csrf-missing-token":
        _s, headers, body = fetch(url, {}, timeout)
        text = body.decode("utf-8", "replace")
        samesite = "samesite" in headers.get("set-cookie", "").lower()
        if samesite:
            return False, "the session cookie sets SameSite", body
        for form_body, attrs in zip(_FORM.findall(text), _FORM_TAG.findall(text)):
            method = _METHOD.search(attrs)
            if (method.group(1).lower() if method else "get") != "post":
                continue
            if _CSRF_FIELD.search(form_body):
                continue
            return True, "a POST form carries no anti-CSRF token", body
        return False, "no tokenless POST form observed", body

    raise ValueError(f"no reproduction signal is defined for {kind!r}")


# --------------------------------------------------------------------------- #
# The reproduction.
# --------------------------------------------------------------------------- #

def _origin(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, "", "", ""))


def _authorize_asset(record: Optional[AuthorizationRecord], url: str,
                     allow_private: bool) -> None:
    """Authorize the asset a request belongs to.

    The exact URL is tried first, so a record that names it is honoured. When it
    does not, the *origin* decides: the web layer authorizes the asset an
    operator declared and then requests paths and parameters on it (that is how
    the exposed-file probe works), and the query string of a probe is a
    parameter of that asset, not a new one.
    """
    try:
        authorize(record, url, allow_private)
        return
    except Exception:
        origin = _origin(url)
        if origin == url:
            raise
        authorize(record, origin, allow_private)


def _control_url_for(url: str, control_base: str) -> str:
    """The same request against the control origin, path and query preserved."""
    parts = urllib.parse.urlsplit(url)
    base = urllib.parse.urlsplit(control_base)
    if not base.netloc:
        raise ValueError(f"control URL has no host: {control_base!r}")
    return urllib.parse.urlunsplit(
        (base.scheme or parts.scheme, base.netloc,
         parts.path or base.path or "/", parts.query, parts.fragment))


def reproduce(
    result: WebProbeResult,
    record: Optional[AuthorizationRecord],
    *,
    control_url: str = "",
    allow_private: bool = False,
    headers: Optional[dict] = None,
    engine: str = "raw",
    timeout: float = 10.0,
    param: str = "q",
    browser: str = "",
) -> WebReproduction:
    """Re-run one lead through ``engine`` and require the control to stay clean."""
    family = ENGINE_FAMILY.get(engine, "")
    if not family:
        raise ValueError(f"unknown web engine {engine!r}; known: "
                         + ", ".join(sorted(ENGINE_FAMILY)))
    out = WebReproduction(kind=result.kind, url=result.url,
                          control_url=control_url, engine=engine, family=family)
    try:
        _authorize_asset(record, result.url, allow_private)
        if control_url:
            _authorize_asset(record, control_url, allow_private)
    except Exception as exc:  # noqa: BLE001 - a refused gate is the answer
        out.verdict, out.detail = BLOCKED, f"the gate refused the request: {exc}"
        return out

    send_headers = dict(headers or {})

    if engine == "chromium":
        if result.kind != "reflected-xss":
            out.verdict = NOT_APPLICABLE
            out.detail = ("a browser observes a rendered DOM, which only the "
                          "reflected-XSS family is judged on")
            return out

        browser_path = browser

        def fetch(url: str, extra: dict, tmo: float):
            dom = fetch_chromium(url, {**send_headers, **extra}, tmo, browser_path)
            return 200, {}, dom.encode("utf-8")

        engine_name = "web-browser"
    else:
        transport = fetch_raw if engine == "raw" else fetch_curl
        engine_name = "web-http" if engine == "raw" else "web-curl"

        def fetch(url: str, extra: dict, tmo: float):
            return transport(url, {**send_headers, **extra}, tmo)

    try:
        target_signal, target_detail, body = signal_for(
            result.kind, fetch, result.url, param=param, timeout=timeout,
            browser=engine == "chromium")
    except FileNotFoundError as exc:
        out.verdict, out.detail = UNAVAILABLE, str(exc)
        return out
    except Exception as exc:  # noqa: BLE001 - a transport failure is reported
        out.verdict, out.detail = UNAVAILABLE, f"{type(exc).__name__}: {exc}"
        return out

    out.target_signal = target_signal
    out.status = 200 if target_signal else 0
    out.body_sha256 = hashlib.sha256(body).hexdigest()
    out.evidence = target_detail
    out.distinct_family = distinct_semantics("web-http", engine_name) is True

    if not target_signal:
        out.verdict = NOT_REPRODUCED
        out.detail = f"the second implementation did not see the signal: {target_detail}"
        return out

    if not control_url:
        out.verdict = UNCONTROLLED
        out.detail = ("the signal reproduced, but no control was supplied; an "
                      "uncontrolled re-run is not a bound reproduction")
        return out

    try:
        control_signal, control_detail, _cb = signal_for(
            result.kind, fetch, _control_url_for(result.url, control_url),
            param=param, timeout=timeout, browser=engine == "chromium")
    except Exception as exc:  # noqa: BLE001
        out.verdict, out.detail = UNAVAILABLE, f"the control could not be read: {exc}"
        return out

    out.control_signal = control_signal
    if control_signal:
        out.verdict = CONTROL_ALSO_VULNERABLE
        out.detail = (f"the control shows the same signal ({control_detail}); the "
                      "comparison proves nothing")
        return out

    out.verdict = VERIFIED if out.distinct_family else REPRODUCED
    out.detail = (f"the target shows the signal ({target_detail}) and the control "
                  f"does not ({control_detail})")
    return out


def reproduce_all(
    results: list[WebProbeResult],
    record: Optional[AuthorizationRecord],
    **kwargs,
) -> list[WebReproduction]:
    """Reproduce every lead; a clean probe is not re-run (there is nothing to bind)."""
    return [reproduce(r, record, **kwargs) for r in results if r.finding]
