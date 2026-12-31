"""Read-only web prober: turn a static web lead into a reproducible observation.

Each probe sends read-only GETs (never a state-changing request) to an authorized
asset and inspects the response. Every probe reuses the central gate
(``blackheart.web.gate.authorize``): an out-of-scope or private asset is refused
before any request is sent. Optional request headers (a session cookie, an API
token) let an authenticated surface be probed. A probe result is a lead, never a
finding.
"""

from __future__ import annotations

import html
import re
import time
import urllib.parse
from dataclasses import dataclass, field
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
#: Content only a metadata service returns. The host string is deliberately NOT a
#: signature: almost every page echoes the request (``og:url``, canonical links,
#: ``__NEXT_DATA__``), so matching ``169.254.169.254`` in a body proved only that
#: the page reflects its own query -- the same false positive the refusal rule
#: fixes for SQLi.
_SSRF_SIGNATURES = re.compile(
    r"ami-id|instance-id|security-credentials|computemetadata|root:x:0:0",
    re.I,
)


def _echo_free(text: str, *sent: str) -> str:
    """``text`` with every value this probe sent removed, in each encoding a
    server may reflect it in.

    A marker that came from the request is not evidence about the response. This
    is the one rule every body-matching detector shares, because the failure it
    prevents is the same in each: a page that echoes its query satisfies a
    detector that only greps the body.
    """
    for value in sorted((v for v in sent if v), key=len, reverse=True):
        forms = (
            value,
            urllib.parse.quote(value, safe=""),
            urllib.parse.quote_plus(value, safe=""),
            value.replace("/", "\\/"),
            html.escape(value),
        )
        for form in forms:
            if form:
                text = text.replace(form, " ")
    return text


def _inert_html_context(text: str, index: int) -> str:
    """Name the inert HTML context at ``index``, or ``""`` when it is live markup.

    A payload inside a script or style block, or inside a comment, is text a
    browser does not parse as markup, so its presence proves reflection, not
    execution.
    """
    if index < 0:
        return ""
    before = text[:index].lower()
    for opener, closer, name in (("<script", "</script>", "a script block"),
                                 ("<style", "</style>", "a style block"),
                                 ("<!--", "-->", "an HTML comment")):
        if before.rfind(opener) > before.rfind(closer):
            return name
    return ""


def _external_redirect_host(location: str, base_url: str) -> str:
    """The off-site host ``location`` points at, or ``""`` when it stays on site.

    ``evil.example`` inside a same-origin URL (a ``?next=`` value, a path
    segment) is not a redirect to ``evil.example``; the Location header has to
    *name* another host.
    """
    target = urllib.parse.urlsplit(location.strip())
    if not target.netloc:
        return ""
    host = target.hostname or ""
    if not host or host.lower() == (urllib.parse.urlsplit(base_url).hostname or "").lower():
        return ""
    return host


def _shared_cacheable(headers: dict) -> bool:
    """Whether a shared cache may store this response.

    A reflected Host header poisons a cache only when something in front of the
    application is allowed to store the response, so that is the precondition a
    host-header result has to establish before it claims impact.
    """
    control = (headers.get("cache-control") or "").lower()
    if "public" in control or "s-maxage" in control:
        return True
    return any(h in headers for h in ("x-cache", "cf-cache-status", "surrogate-control"))


#: Statuses an edge returns when it refuses the client rather than answering.
_REFUSAL_STATUSES = frozenset({403, 429, 503})

#: A refusal that carries one of these is a *mitigation*, not an application
#: answer: the site stopped talking to us. Treating that as "probe found nothing"
#: would report a blocked run as a clean one.
_BLOCK_SIGNATURE = re.compile(
    r"x-vercel-mitigated|vercel security checkpoint|cf-mitigated|cf-error|"
    r"error code: 10\d\d|attention required|just a moment|access denied|"
    r"request blocked|request rejected|captcha|incapsula|sucuri|"
    r"security checkpoint|bot detection",
    re.I,
)

#: Sensitive paths a deployment leaks by accident, each with the signature that
#: proves the response is the file and not a soft-404 page. A 200 alone is never
#: a finding: a single-page app answers 200 for every path.
_EXPOSED_FILES: tuple[tuple[str, bytes, str], ...] = (
    ("/.git/config", b"[core]", "git configuration (repository disclosure)"),
    ("/.env", b"APP_KEY=", "environment file (application secrets)"),
    ("/.svn/entries", b"dir\n", "Subversion metadata"),
    ("/.DS_Store", b"Bud1", "macOS directory index"),
    ("/.aws/credentials", b"aws_access_key_id", "AWS credentials"),
    ("/.ssh/id_rsa", b"PRIVATE KEY", "private key"),
    ("/server-status", b"Apache Server Status", "Apache server-status"),
    ("/actuator/env", b"propertySources", "Spring Boot environment"),
    ("/phpinfo.php", b"phpinfo()", "PHP configuration"),
    ("/backup.sql", b"CREATE TABLE", "database dump"),
)

_FORM = re.compile(r"<form[^>]*>(.*?)</form>", re.I | re.S)
_FORM_TAG = re.compile(r"<form([^>]*)>", re.I)
_METHOD = re.compile(r'method\s*=\s*["\']?(\w+)', re.I)
_ACTION = re.compile(r'action\s*=\s*["\']([^"\']*)', re.I)
_CSRF_FIELD = re.compile(
    r'name\s*=\s*["\'][^"\']*(?:csrf|xsrf|token|authenticity|_token)[^"\']*["\']', re.I)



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
    #: True when the site refused this client (a WAF/rate-limit mitigation)
    #: instead of answering. A blocked result is evidence of nothing.
    blocked: bool = False
    #: The response body the observation came from. Not serialised: it is the
    #: input to the truth record's hash, not report content.
    body: bytes = field(default=b"", repr=False, compare=False)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind, "url": self.url, "sent": self.sent,
            "status": self.status, "finding": self.finding,
            "detail": self.detail, "evidence": self.evidence,
            "blocked": self.blocked,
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
        # Wall tracking: a mitigation that starts mid-run means every later
        # refusal is the edge talking, not the application. A *single* refusal is
        # not a wall -- a WAF rule on one sensitive path is a per-path refusal,
        # and the rest of the run is still worth making -- so a wall is confirmed
        # by asking the site's base URL once whether it is still answering.
        self._wall: Optional[str] = None
        self._saw_success = False
        self._requests = 0
        self._refused_urls: set[str] = set()
        self._refusal_streak = 0
        self._needs_wall_check = False
        self._wall_checks = 0

    def _authorize(self) -> None:
        authorize(self.record, self.base_url, self.allow_private)

    def _observe(self, status: int, headers, body: bytes, url: str) -> None:
        """Record a response, and notice when the site stops answering us.

        A refusal carrying a mitigation signature, or a refusal after this run
        already got a real answer, means *this request* proved nothing. It is
        never read as "the probe found nothing".
        """
        self._requests += 1
        if 200 <= status < 400:
            self._saw_success = True
            self._refusal_streak = 0
            return
        if status not in _REFUSAL_STATUSES:
            return
        try:
            head = " ".join(f"{k}: {v}" for k, v in headers.items())
        except AttributeError:
            head = ""
        text = head + " " + body[:2048].decode("utf-8", "replace")
        if not (_BLOCK_SIGNATURE.search(text) or self._saw_success):
            return  # an ordinary 403 (an access-controlled path), not a mitigation
        self._refused_urls.add(url)
        self._refusal_streak += 1
        if self._refusal_streak >= 2:
            self._needs_wall_check = True

    def _confirm_wall(self) -> None:
        """Ask the base URL whether the *client* is refused, or only a path was."""
        self._needs_wall_check = False
        self._wall_checks += 1
        status, headers, body = get(self.base_url, headers=dict(self.headers),
                                    timeout=self.timeout)
        self._requests += 1
        if 200 <= status < 400:
            self._refusal_streak = 0  # the site still answers: per-path refusals
            return
        try:
            head = " ".join(f"{k}: {v}" for k, v in headers.items())
        except AttributeError:
            head = ""
        text = head + " " + body[:2048].decode("utf-8", "replace")
        if status in _REFUSAL_STATUSES and _BLOCK_SIGNATURE.search(text):
            self._wall = (
                f"the site refused this client (HTTP {status} on the base URL after "
                f"{self._requests} request(s)); blocked, not a negative"
            )

    def _maybe_check_wall(self) -> None:
        """Confirm a suspected wall, at most twice per run (it costs a request)."""
        if self._needs_wall_check and self._wall is None and self._wall_checks < 2:
            self._confirm_wall()

    def _is_mitigation(self, status: int, headers, body: bytes) -> bool:
        """True when a response is the edge refusing us, not the application answering.

        A body or header carrying a mitigation signature is a refusal *whatever*
        its status, because some WAFs serve a challenge page with HTTP 200; a
        403/429/503 after this run already got a real answer is the edge starting
        to refuse. Either way the response says nothing about the application, so
        a probe must not draw a conclusion from it. Measured against nbx.com: the
        boolean differential compared two Cloudflare block pages that differed
        only in the echoed URL and reported a SQL injection.
        """
        try:
            head = " ".join(f"{k}: {v}" for k, v in headers.items())
        except AttributeError:
            head = ""
        text = head + " " + body[:2048].decode("utf-8", "replace")
        if _BLOCK_SIGNATURE.search(text):
            return True
        return status in _REFUSAL_STATUSES and self._saw_success

    def _blocked_result(self, kind: str, url: str, status: int, reason: str) -> WebProbeResult:
        """The result of a probe whose evidence turned out to be a mitigation."""
        self._refused_urls.add(url)
        return WebProbeResult(kind, url, status > 0, status, False,
                              f"refused by a mitigation ({reason}); "
                              "this request proved nothing", "", blocked=True)

    def _get(self, url: str, headers: Optional[dict] = None):
        merged = dict(self.headers)
        merged.update(headers or {})
        status, hdrs, body = get(url, headers=merged, timeout=self.timeout)
        self._observe(status, hdrs, body, url)
        return status, hdrs, body

    def reflected_xss(self, payload: str = _XSS_PAYLOAD) -> WebProbeResult:
        url = with_param(self.base_url, self.param, payload)
        self._authorize()
        status, headers, body = self._get(url)
        if self._is_mitigation(status, headers, body):
            return self._blocked_result("reflected-xss", url, status,
                                        "the page that answered is a mitigation")
        text = body.decode("utf-8", "replace")
        reflected = payload in text
        evidence = ""
        if not reflected:
            return WebProbeResult("reflected-xss", url, status > 0, status, False,
                                  "payload not reflected unescaped", "", body=body)
        i = text.find(payload)
        evidence = text[max(0, i - 40):i + 120]
        # Reflection is not execution: the payload has to land in markup a browser
        # parses. A JSON or plain-text answer is data, and a script, style or
        # comment body is text, so neither can run the payload.
        content_type = (headers.get("content-type") or "").lower()
        if content_type and "html" not in content_type:
            return WebProbeResult(
                "reflected-xss", url, status > 0, status, False,
                f"the payload is echoed into {content_type!r}, which is data, not markup",
                evidence, body=body)
        inert = _inert_html_context(text, i)
        if inert:
            return WebProbeResult(
                "reflected-xss", url, status > 0, status, False,
                f"the payload is echoed inside {inert}, where it is not executable",
                evidence, body=body)
        return WebProbeResult("reflected-xss", url, status > 0, status, True,
                              "payload reflected verbatim (unescaped) into markup",
                              evidence, body=body)

    def open_redirect(self, target: str = _REDIRECT_TARGET) -> WebProbeResult:
        url = with_param(self.base_url, self.param, target)
        self._authorize()
        status, headers, _b = self._get(url)
        location = headers.get("location", "")
        # The Location has to name the attacker's host. A same-origin Location
        # that merely carries the target in a query string is a redirect the site
        # still controls, which is what the parameter is for.
        external = _external_redirect_host(location, self.base_url) if 300 <= status < 400 else ""
        attacker_host = urllib.parse.urlsplit(target).hostname or ""
        redirected = bool(external) and external == attacker_host
        if redirected:
            detail = f"redirects to an external host ({location})"
        elif external:
            detail = f"redirects to a third-party host ({external}), not the probe's own"
        elif 300 <= status < 400 and attacker_host and attacker_host in location:
            detail = "the target appears inside a same-origin Location, not as its host"
        else:
            detail = "no external redirect observed"
        return WebProbeResult("open-redirect", url, status > 0, status, redirected,
                              detail, location[:200])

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
        """Error-based, then a boolean differential whose baseline must be stable."""
        url = with_param(self.base_url, self.param, payload)
        self._authorize()
        status, _h, body = self._get(url)
        text = body.decode("utf-8", "replace")
        m = _SQL_ERRORS.search(text)
        if m:
            return WebProbeResult("sql-injection", url, status > 0, status, True,
                                  "database error surfaced by a quote payload", m.group(0),
                                  body=body)
        # The same request twice must answer the same bytes. A page that rotates a
        # locale list, a nonce or a cache key differs between two *identical*
        # requests, and attributing that to the payload is the false positive this
        # probe exists not to make (measured on a live portal: alternating hreflang
        # blocks read as a predicate differential).
        _s, _h, repeat_body = self._get(url)
        if repeat_body != body:
            return WebProbeResult("sql-injection", url, status > 0, status, False,
                                  "response is not deterministic for the same request; "
                                  "no differential can be attributed to the payload", "",
                                  body=repeat_body)
        true_url = with_param(self.base_url, self.param, "blk9c1f' AND '1'='1")
        false_url = with_param(self.base_url, self.param, "blk9c1f' AND '1'='2")
        s_true, h_true, t_body = self._get(true_url)
        s_false, h_false, f_body = self._get(false_url)
        # A differential is evidence only when both arms are real answers: two
        # mitigation pages differ in the URL they echo, and two error pages
        # differ for reasons that have nothing to do with a database.
        if any(self._is_mitigation(s, h, b)
               for s, h, b in ((s_true, h_true, t_body), (s_false, h_false, f_body))):
            return self._blocked_result("sql-injection", url, status,
                                        "the boolean differential compared mitigations")
        if not (200 <= s_true < 400 and 200 <= s_false < 400):
            return WebProbeResult(
                "sql-injection", url, status > 0, status, False,
                f"no conclusion: the differential arms answered HTTP {s_true}/{s_false}, "
                "so a body difference is not a database response", "", body=f_body)
        # Compare the answers, not the echoes: the two arms carry different
        # payloads, so any page that reflects its query differs by construction.
        payload_true = "blk9c1f' AND '1'='1"
        payload_false = "blk9c1f' AND '1'='2"
        t_answer = _echo_free(t_body.decode("utf-8", "replace"), payload, payload_true)
        f_answer = _echo_free(f_body.decode("utf-8", "replace"), payload, payload_false)
        # A difference only means something if the false payload reproduces it.
        _s, _h, f_again = self._get(false_url)
        f_again_answer = _echo_free(f_again.decode("utf-8", "replace"), payload, payload_false)
        differential = t_answer != f_answer and f_again_answer == f_answer
        if differential:
            detail = "true/false predicate changed the response reproducibly"
        elif t_answer != f_answer:
            detail = "the false payload did not reproduce; the difference is not attributable"
        else:
            detail = "the arms differ only by the reflected payload"
        return WebProbeResult("sql-injection", url, status > 0, status, differential,
                              detail, "", body=f_body)

    def ssrf(self, target: Optional[str] = None, collaborator: Optional[str] = None) -> WebProbeResult:
        """Reflected metadata signature, or a blind probe to the operator's collaborator."""
        target = target or collaborator or _SSRF_TARGET
        url = with_param(self.base_url, self.param, target)
        self._authorize()
        status, _h, body = self._get(url)
        text = body.decode("utf-8", "replace")
        m = _SSRF_SIGNATURES.search(_echo_free(text, target))
        if m:
            return WebProbeResult("ssrf", url, status > 0, status, True,
                                  "response contains cloud-metadata content", m.group(0),
                                  body=body)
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

    def exposed_files(self) -> list[WebProbeResult]:
        """Well-known sensitive paths, each confirmed by its own signature.

        A 200 is never enough: a single-page app answers 200 for every path, so
        the probe requires the file's own content signature before it calls the
        response a disclosure.
        """
        parts = urllib.parse.urlsplit(self.base_url)
        origin = f"{parts.scheme}://{parts.netloc}"
        results: list[WebProbeResult] = []
        for path, signature, label in _EXPOSED_FILES:
            self._maybe_check_wall()
            if self._wall:
                break
            url = origin + path
            self._authorize()
            status, headers, body = self._get(url)
            matched = status == 200 and signature in body
            results.append(WebProbeResult(
                "exposed-file", url, status > 0, status, matched,
                (f"{label} is served without authentication" if matched
                 else f"not disclosed (HTTP {status})"),
                (f"signature {signature.decode('ascii', 'replace')!r}; "
                 f"content-type={headers.get('content-type', '')!r}; {len(body)} bytes")
                if matched else "",
                body=body if matched else b""))
        return results

    def host_header_injection(self, evil: str = "evil.example") -> WebProbeResult:
        """A forged Host / X-Forwarded-Host that the application echoes."""
        self._authorize()
        status, headers, body = self._get(
            self.base_url, headers={"Host": evil, "X-Forwarded-Host": evil})
        if self._is_mitigation(status, headers, body):
            return self._blocked_result("host-header-injection", self.base_url, status,
                                        "the page that answered is a mitigation")
        text = body.decode("utf-8", "replace")
        location = headers.get("location", "")
        reflected = evil in text or evil in location
        if not reflected:
            return WebProbeResult("host-header-injection", self.base_url, status > 0,
                                  status, False, "the forged host is not reflected", "",
                                  body=body)
        evidence = location or text[:200]
        # A reflected Host is the *mechanism*; impact needs a shared cache that
        # may store the poisoned answer, so an uncacheable response is a lead.
        if not _shared_cacheable(headers):
            return WebProbeResult(
                "host-header-injection", self.base_url, status > 0, status, False,
                "the forged host is reflected, but the response is not shared-cacheable, "
                "so no cache-poisoning impact is established", evidence, body=body)
        return WebProbeResult(
            "host-header-injection", self.base_url, status > 0, status, True,
            "the forged host is reflected in a shared-cacheable response", evidence,
            body=body)

    def csrf_protection(self) -> list[WebProbeResult]:
        """A state-changing form with no anti-CSRF token and no SameSite cookie.

        This is a lead, not a proof: a token may be checked out of band, and the
        absence of a cookie attribute is only meaningful when the form is
        authenticated. The result names exactly what was observed.
        """
        self._authorize()
        status, headers, body = self._get(self.base_url)
        if self._is_mitigation(status, headers, body):
            return [self._blocked_result("csrf-missing-token", self.base_url, status,
                                         "the page that answered is a mitigation")]
        text = body.decode("utf-8", "replace")
        set_cookie = headers.get("set-cookie", "")
        samesite = "samesite" in set_cookie.lower()
        results: list[WebProbeResult] = []
        for form_body, attrs in zip(_FORM.findall(text), _FORM_TAG.findall(text)):
            method_match = _METHOD.search(attrs)
            method = method_match.group(1).lower() if method_match else "get"
            if method != "post":
                continue
            if _CSRF_FIELD.search(form_body):
                continue
            if samesite:
                continue
            action_match = _ACTION.search(attrs)
            action = action_match.group(1) if action_match else ""
            if not set_cookie:
                # No session was established here, so the action may require no
                # authentication at all -- which the program's own policy excludes
                # from CSRF. Record the observation without claiming a bug.
                results.append(WebProbeResult(
                    "csrf-missing-token", self.base_url, status > 0, status, False,
                    "a POST form carries no anti-CSRF token, but this page sets no session "
                    "cookie, so the action may be unauthenticated; confirm before reporting",
                    f"action={action!r}; set-cookie=''", body=body))
                continue

            results.append(WebProbeResult(
                "csrf-missing-token", self.base_url, status > 0, status, True,
                "a POST form carries no anti-CSRF token and the session cookie "
                "sets no SameSite attribute",
                f"action={action!r}; set-cookie={set_cookie[:160]!r}", body=body))
        return results

    def probe_all(self, *, include: Optional[tuple[str, ...]] = None) -> list[WebProbeResult]:
        """Run the read-only probes, or the named subset.

        ``include`` names probe families; an unknown name raises so a typo cannot
        silently run fewer probes than the operator asked for.
        """
        families = {
            "xss": lambda: [self.reflected_xss()],
            "redirect": lambda: [self.open_redirect()],
            "cors": lambda: [self.cors_credentials()],
            "sqli": lambda: [self.sql_injection()],
            "ssrf": lambda: [self.ssrf()],
            "files": self.exposed_files,
            "host-header": lambda: [self.host_header_injection()],
            "csrf": self.csrf_protection,
        }
        names: tuple[str, ...]
        if include is None:
            names = ("xss", "redirect", "cors", "sqli", "ssrf", "files")
        else:
            unknown = sorted(set(include) - set(families))
            if unknown:
                raise ValueError(
                    f"unknown web probe(s) {', '.join(unknown)}; known: "
                    + ", ".join(sorted(families)))
            names = tuple(include)
        results: list[WebProbeResult] = []
        for name in names:
            self._maybe_check_wall()
            if self._wall:
                break
            results.extend(families[name]())
        for result in results:
            if result.blocked:
                continue  # already stated as a refusal by the probe that ran it
            if result.url in self._refused_urls and result.status in _REFUSAL_STATUSES:
                result.blocked = True
                result.finding = False
                result.detail = (f"refused by a mitigation ({result.detail}); "
                                 "this request proved nothing")
        if self._wall:
            results.append(WebProbeResult(
                "blocked", self.base_url, False, status=0, blocked=True,
                detail=self._wall,
                evidence="a mitigation refused the client at the base URL, so every "
                         "refusal above is the edge answering, not the application, "
                         "and this run proves nothing"))
        return results


def probe_web(record: AuthorizationRecord, base_url: str, param: str = "q",
              *, allow_private: bool = False, headers: Optional[dict] = None,
              include: Optional[tuple[str, ...]] = None) -> list[WebProbeResult]:
    """Run the selected read-only probes against ``base_url`` under ``record``."""
    return WebProbe(record, base_url, param, allow_private=allow_private,
                    headers=headers).probe_all(include=include)

