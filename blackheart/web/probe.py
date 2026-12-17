"""Read-only web prober: turn a static web lead into a reproducible observation.

Each probe sends read-only GETs (never a state-changing request) to an authorized
asset and inspects the response. Every probe reuses the central gate
(``blackheart.web.gate.authorize``): an out-of-scope or private asset is refused
before any request is sent. Optional request headers (a session cookie, an API
token) let an authenticated surface be probed. A probe result is a lead, never a
finding.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Optional

from ..models import AuthorizationRecord
from .collaborator import LocalCollaborator, RemoteCollaborator
from .gate import authorize, get, with_param

_XSS_MARKER = "blk9c1f"
_XSS_PAYLOAD = f"{_XSS_MARKER}<svg/onload=blk>"
_REDIRECT_TARGET = "https://evil.example/blk9c1f"
_CORS_ORIGIN = "https://evil.example"
_SSRF_TARGET = "http://169.254.169.254/latest/meta-data/"

_SQL_ERRORS = re.compile(
    r"SQL syntax|mysql_|mysqli_|ORA-\d{4,}|PostgreSQL|SQLite|Unclosed quotation mark|"
    r"ODBC|SQLServer|quoted string not properly terminated|syntax error at or near",
    re.I,
)
_SSRF_SIGNATURES = re.compile(
    r"ami-id|instance-id|security-credentials|computemetadata|root:x:0:0|"
    r"metadata\.google|169\.254\.169\.254",
    re.I,
)


@dataclass
class WebProbeResult:
    """The outcome of one read-only probe. ``finding`` is a lead, not a finding."""

    kind: str
    url: str
    sent: bool
    status: int = 0
    finding: bool = False
    detail: str = ""
    evidence: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind, "url": self.url, "sent": self.sent,
            "status": self.status, "finding": self.finding,
            "detail": self.detail, "evidence": self.evidence,
        }


class WebProbe:
    """Read-only probes against one authorized asset."""

    def __init__(self, record: AuthorizationRecord, base_url: str, param: str = "q",
                 *, allow_private: bool = False, timeout: float = 10.0,
                 headers: Optional[dict] = None):
        self.record = record
        self.base_url = base_url
        self.param = param
        self.allow_private = allow_private
        self.timeout = timeout
        self.headers = dict(headers or {})

    def _authorize(self) -> None:
        authorize(self.record, self.base_url, self.allow_private)

    def _get(self, url: str, headers: Optional[dict] = None):
        merged = dict(self.headers)
        merged.update(headers or {})
        return get(url, headers=merged, timeout=self.timeout)

    def reflected_xss(self, payload: str = _XSS_PAYLOAD) -> WebProbeResult:
        url = with_param(self.base_url, self.param, payload)
        self._authorize()
        status, _h, body = self._get(url)
        text = body.decode("utf-8", "replace")
        reflected = payload in text
        evidence = ""
        if reflected:
            i = text.find(_XSS_MARKER)
            evidence = text[max(0, i - 40):i + 120]
        return WebProbeResult("reflected-xss", url, status > 0, status, reflected,
                              "payload reflected verbatim (unescaped)" if reflected
                              else "payload not reflected unescaped", evidence)

    def open_redirect(self, target: str = _REDIRECT_TARGET) -> WebProbeResult:
        url = with_param(self.base_url, self.param, target)
        self._authorize()
        status, headers, _b = self._get(url)
        location = headers.get("location", "")
        redirected = 300 <= status < 400 and "evil.example" in location
        return WebProbeResult("open-redirect", url, status > 0, status, redirected,
                              f"redirects to an external host ({location})" if redirected
                              else "no external redirect observed", location[:200])

    def cors_credentials(self, origin: str = _CORS_ORIGIN) -> WebProbeResult:
        self._authorize()
        status, headers, _b = self._get(self.base_url, headers={"Origin": origin})
        allow_origin = headers.get("access-control-allow-origin", "")
        allow_creds = headers.get("access-control-allow-credentials", "").lower()
        finding = allow_origin == origin and allow_creds == "true"
        return WebProbeResult("cors-credentials", self.base_url, status > 0, status, finding,
                              f"reflects Origin with credentials ({allow_origin})" if finding
                              else "Origin not reflected with credentials",
                              f"allow-origin={allow_origin!r} allow-credentials={allow_creds!r}")

    def sql_injection(self, payload: str = "blk9c1f'") -> WebProbeResult:
        """Error-based, then a boolean differential."""
        url = with_param(self.base_url, self.param, payload)
        self._authorize()
        status, _h, body = self._get(url)
        text = body.decode("utf-8", "replace")
        m = _SQL_ERRORS.search(text)
        if m:
            return WebProbeResult("sql-injection", url, status > 0, status, True,
                                  "database error surfaced by a quote payload", m.group(0))
        true_url = with_param(self.base_url, self.param, "blk9c1f' AND '1'='1")
        false_url = with_param(self.base_url, self.param, "blk9c1f' AND '1'='2")
        _s, _h, t_body = self._get(true_url)
        _s, _h, f_body = self._get(false_url)
        differential = t_body != f_body
        return WebProbeResult("sql-injection", url, status > 0, status, differential,
                              "true/false predicate changed the response" if differential
                              else "no database error and no predicate differential", "")

    def ssrf(self, target: Optional[str] = None, collaborator: Optional[str] = None) -> WebProbeResult:
        """Reflected metadata signature, or a blind probe to the operator's collaborator."""
        target = target or collaborator or _SSRF_TARGET
        url = with_param(self.base_url, self.param, target)
        self._authorize()
        status, _h, body = self._get(url)
        text = body.decode("utf-8", "replace")
        m = _SSRF_SIGNATURES.search(text)
        if m:
            return WebProbeResult("ssrf", url, status > 0, status, True,
                                  "response contains cloud-metadata content", m.group(0))
        if collaborator:
            return WebProbeResult("ssrf", url, status > 0, status, False,
                                  "blind SSRF probe sent to the collaborator; verify a hit out-of-band",
                                  collaborator)
        return WebProbeResult("ssrf", url, status > 0, status, False,
                              "no metadata signature", "")

    def ssrf_collaborator(self) -> WebProbeResult:
        """A loopback out-of-band listener: point the param at it and see if the target connects back."""
        with LocalCollaborator() as collab:
            url = with_param(self.base_url, self.param, collab.url)
            self._authorize()
            status, _h, _b = self._get(url)
            time.sleep(0.5)
            hit = bool(collab.hits)
            return WebProbeResult(
                "ssrf", url, status > 0, status, hit,
                f"the target fetched the collaborator ({len(collab.hits)} hit(s))" if hit
                else "the target did not fetch the collaborator",
                ",".join(collab.hits)[:200],
            )

    def ssrf_remote(self, collaborator_url: str, poll_url: str) -> WebProbeResult:
        """A blind SSRF against a remote collaborator the operator controls."""
        url = with_param(self.base_url, self.param, collaborator_url)
        self._authorize()
        status, _h, _b = self._get(url)
        time.sleep(0.5)
        poll = RemoteCollaborator(poll_url).poll()
        hit = bool(poll.hits)
        return WebProbeResult(
            "ssrf", url, status > 0, status, hit,
            f"the remote collaborator recorded a hit ({len(poll.hits)})" if hit
            else f"no hit at the collaborator ({poll.detail})",
            poll.detail[:200],
        )

    def probe_all(self) -> list[WebProbeResult]:
        return [
            self.reflected_xss(), self.open_redirect(), self.cors_credentials(),
            self.sql_injection(), self.ssrf(),
        ]


def probe_web(record: AuthorizationRecord, base_url: str, param: str = "q",
              *, allow_private: bool = False, headers: Optional[dict] = None) -> list[WebProbeResult]:
    """Run every probe against ``base_url`` under ``record``'s authorization."""
    return WebProbe(record, base_url, param, allow_private=allow_private,
                    headers=headers).probe_all()
