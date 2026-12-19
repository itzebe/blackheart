"""Active web probes: the few requests that are not a plain GET.

A read-only probe cannot reach the classes a web program pays most for -- a
stored payload, an object read by the wrong identity, a schema that answers
introspection. These probes send one POST or a two-identity GET, so they are a
separate, explicitly opted-in path (:class:`ActiveProbe`) and every request still
passes the same authorization gate the read-only probes use: an asset that is not
``AUTHORIZED`` with every program check passed is refused before a request is
sent. The probes are bounded (one POST, one follow-up GET), carry no exploit
chain, and never delete or modify a resource beyond the field the operator names.

A result is a lead, never a finding: the stored payload is evidence of
reflection, not of a victim, and an identical response to a second identity is
evidence of a missing object check only when the operator supplied a marker that
proves the response is that object.
"""

from __future__ import annotations

import json
import urllib.parse
from dataclasses import dataclass
from typing import Optional

from ..models import AuthorizationRecord
from ..noise import paced
from .gate import authorize, get, post
from .probe import WebProbeResult

_XSS_MARKER = "blk9c1f"
_STORED_PAYLOAD = f"{_XSS_MARKER}<svg/onload=blk>"
_INTROSPECTION = {"query": "{__schema{queryType{name} types{name kind}}}"}


@dataclass
class ActiveProbe:
    """The explicitly opted-in probes. Every request re-checks authorization."""

    record: AuthorizationRecord
    base_url: str
    headers: Optional[dict] = None
    allow_private: bool = False
    timeout: float = 10.0

    def __post_init__(self) -> None:
        self.headers = {str(k): str(v) for k, v in (self.headers or {}).items()}

    def _authorize(self, url: str) -> None:
        """Authorize the operator's declared asset, not a derived path.

        The crawler already treats a discovered same-origin link as covered by
        the authorized base; a probe follows the same rule. A URL on another
        origin is a separate asset and must be authorized in its own right.
        """
        if urllib.parse.urlsplit(url).netloc == urllib.parse.urlsplit(self.base_url).netloc:
            authorize(self.record, self.base_url, self.allow_private)
        else:
            authorize(self.record, url, self.allow_private)

    def _get(self, url: str, headers: Optional[dict] = None, *,
             with_base: bool = True):
        merged: dict[str, str] = dict(self.headers or {}) if with_base else {}
        merged.update({str(k): str(v) for k, v in (headers or {}).items()})
        with paced(urllib.parse.urlsplit(url).netloc):
            return get(url, headers=merged, timeout=self.timeout)

    def _post(self, url: str, body: bytes, headers: Optional[dict] = None):
        merged: dict[str, str] = {"Content-Type": "application/x-www-form-urlencoded"}
        merged.update(self.headers or {})
        merged.update({str(k): str(v) for k, v in (headers or {}).items()})
        with paced(urllib.parse.urlsplit(url).netloc):
            return post(url, body, headers=merged, timeout=self.timeout)

    def stored_xss(self, post_url: str, field: str, display_url: str,
                   payload: str = _STORED_PAYLOAD) -> WebProbeResult:
        """Submit a payload once, then read it back from the page that renders it.

        The submission is the one state-changing request this package makes, and
        it writes only ``field`` on the operator-named form. A payload that comes
        back unescaped is a lead: the operator still has to name the victim.
        """
        self._authorize(post_url)
        body = urllib.parse.urlencode({field: payload}).encode()
        status, _h, _b = self._post(post_url, body)
        if status == 0:
            return WebProbeResult(
                "stored-xss", post_url, False, status, False,
                "the submission did not reach the target", "")
        self._authorize(display_url)
        d_status, _h, d_body = self._get(display_url)
        text = d_body.decode("utf-8", "replace")
        reflected = payload in text
        evidence = ""
        if reflected:
            i = text.find(_XSS_MARKER)
            evidence = text[max(0, i - 40):i + 120]
        return WebProbeResult(
            "stored-xss", display_url, d_status > 0, d_status, reflected,
            "the stored payload is rendered verbatim (unescaped)" if reflected
            else "the stored payload is not rendered unescaped",
            evidence, body=d_body)

    def bola(self, url: str, marker: str,
             other_headers: Optional[dict] = None) -> WebProbeResult:
        """Read one object as its owner, then as a second identity.

        ``marker`` is a string that proves the response is that object (an
        account id, an email, a private field value). Without it the probe cannot
        tell a shared public page from a broken object-level check, so it reports
        no finding and says why. ``other_headers=None`` means the second read is
        unauthenticated, which tests missing authentication rather than missing
        authorization.
        """
        self._authorize(url)
        o_status, _h, o_body = self._get(url)
        o_text = o_body.decode("utf-8", "replace")
        if o_status == 0:
            return WebProbeResult(
                "bola", url, False, o_status, False,
                "the owner's request did not reach the target", "")
        if marker not in o_text:
            return WebProbeResult(
                "bola", url, o_status > 0, o_status, False,
                f"the owner's response does not contain the marker {marker!r}; "
                "no object-level conclusion can be drawn", "")
        a_status, _h, a_body = self._get(
            url, headers=other_headers or {}, with_base=other_headers is not None)
        a_text = a_body.decode("utf-8", "replace")
        leaked = a_status == o_status and marker in a_text
        who = "an unauthenticated caller" if other_headers is None else "a second identity"
        return WebProbeResult(
            "bola", url, a_status > 0, a_status, leaked,
            f"{who} received the owner's object (marker present)" if leaked
            else f"{who} did not receive the owner's object",
            f"owner HTTP {o_status}; {who} HTTP {a_status}", body=a_body)

    def graphql_introspection(self, endpoint: Optional[str] = None) -> WebProbeResult:
        """One introspection query. A schema that answers it is a disclosure lead."""
        url = endpoint or self.base_url
        self._authorize(url)
        body = json.dumps(_INTROSPECTION).encode()
        status, _h, resp = self._post(
            url, body, headers={"Content-Type": "application/json"})
        text = resp.decode("utf-8", "replace")
        open_schema = '"__schema"' in text and '"queryType"' in text
        return WebProbeResult(
            "graphql-introspection", url, status > 0, status, open_schema,
            "GraphQL introspection is enabled" if open_schema
            else "introspection is disabled or the endpoint is not GraphQL",
            text[:200] if open_schema else "", body=resp)

    def probe_all(self, *, post_url: str = "", field: str = "",
                  display_url: str = "", object_url: str = "", marker: str = "",
                  other_headers: Optional[dict] = None,
                  graphql_url: str = "") -> list[WebProbeResult]:
        """Run every active probe the operator supplied the inputs for."""
        results: list[WebProbeResult] = []
        if post_url and field and display_url:
            results.append(self.stored_xss(post_url, field, display_url))
        if object_url and marker:
            results.append(self.bola(object_url, marker, other_headers))
        if graphql_url:
            results.append(self.graphql_introspection(graphql_url))
        return results
