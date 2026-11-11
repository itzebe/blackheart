"""Deterministic web vulnerability oracles.

Discovery and verification are separate systems: the agent or scanner that
surfaces a candidate finding can never confirm its own bug. A finding stays a
*lead* until the matching oracle here reproduces it against the target and a
deterministic (non-AI) signal fires. Every oracle returns a boolean plus a
reproducible request/response trace — never a confidence score.

Each oracle receives the finding dict, an optional scope checker and an
injectable ``fetcher`` (defaulting to :class:`blackheart.safehttp.SafeFetcher`),
so the whole library is testable without a network.

Capability provenance
---------------------
Adapted from the Agentic-Bug-Hunter project's ``bughunter/tools/verifiers/``
(MIT licence, https://github.com/awarexone/Agentic-Bug-Hunter): the oracle
designs (open-redirect Location oracle, sensitive-file content oracle,
auth-bypass anon-vs-protected differential, IDOR two-identity differential,
SQLi error + separated-distribution timing oracle, OOB callback correlation)
are ported. See ``docs/INTEGRATIONS.md`` for attribution.
"""

from __future__ import annotations

import re
from statistics import median
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse

from ..safehttp import HttpExchange, SafeFetcher


class VerifyResult:
    """The verdict of an oracle run.

    ``confirmed`` True means a deterministic oracle fired and the bug is
    reproducible via ``trace``. ``skipped`` True means the oracle could not run
    (missing inputs / dependency / OOB callback) — that is NOT a pass and NOT a
    fail; the finding stays an unverified lead.
    """

    __slots__ = ("confirmed", "error", "evidence", "oracle", "skipped", "trace", "vuln_class")

    def __init__(
        self,
        confirmed: bool,
        vuln_class: str,
        oracle: str,
        trace: list[HttpExchange] | None = None,
        evidence: str = "",
        error: str | None = None,
        skipped: bool = False,
    ) -> None:
        self.confirmed = confirmed
        self.vuln_class = vuln_class
        self.oracle = oracle
        self.trace = trace or []
        self.evidence = evidence
        self.error = error
        self.skipped = skipped

    def to_dict(self) -> dict:
        return {
            "confirmed": self.confirmed,
            "vuln_class": self.vuln_class,
            "oracle": self.oracle,
            "evidence": self.evidence,
            "error": self.error,
            "skipped": self.skipped,
            "trace": [x.to_dict() for x in self.trace],
        }


def _confirmed(vuln_class, oracle, trace, evidence) -> VerifyResult:
    return VerifyResult(True, vuln_class, oracle, trace, evidence)


def _rejected(vuln_class, oracle, trace, evidence="") -> VerifyResult:
    return VerifyResult(False, vuln_class, oracle, trace, evidence or "oracle did not fire")


def _skipped(vuln_class, reason) -> VerifyResult:
    return VerifyResult(False, vuln_class, reason, [], "", error=reason, skipped=True)


def _fetcher(fetcher, scope_checker=None):
    """Return the injected fetcher, or a scope-bound :class:`SafeFetcher`."""
    return fetcher if fetcher is not None else SafeFetcher(scope_checker=scope_checker)


def _set_param(url: str, param: str, value: str) -> str:
    """Return ``url`` with query ``param`` set to ``value`` (preserving the rest)."""
    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    query[param] = [value]
    return urlunparse(parsed._replace(query=urlencode(query, doseq=True)))


def _finding_url(finding: dict) -> str:
    return str(finding.get("url") or finding.get("endpoint") or "").strip()


# --------------------------------------------------------------------------- #
# Open redirect
# --------------------------------------------------------------------------- #

_ATTACKER_HOST = "evil.example"


def verify_open_redirect(finding: dict, scope_checker=None, fetcher=None) -> VerifyResult:
    """Confirm only when a 3xx ``Location`` resolves to an attacker-controlled host.

    A reflected ``?next=`` value that never becomes a redirect is NOT confirmed —
    the single most common open-redirect false positive.
    """
    url = _finding_url(finding)
    param = finding.get("param")
    if not url:
        return _skipped("open-redirect", "no url in finding")

    attacker = str(finding.get("attacker_host") or _ATTACKER_HOST)
    payload = str(finding.get("payload") or f"https://{attacker}/")
    test_url = _set_param(url, param, payload) if param else url

    ex, _ = _fetcher(fetcher, scope_checker).fetch(test_url, note="open-redirect probe")
    trace = [ex]

    if ex.status not in (301, 302, 303, 307, 308):
        return _rejected("open-redirect", "no 3xx redirect returned", trace,
                         f"status {ex.status} is not a redirect")

    location = ex.response_headers.get("Location") or ex.response_headers.get("location")
    if not location:
        return _rejected("open-redirect", "3xx without Location header", trace)

    dest_host = (urlparse(urljoin(test_url, location)).hostname or "").lower()
    if dest_host == attacker.lower() or dest_host.endswith("." + attacker.lower()):
        return _confirmed("open-redirect",
                          "3xx Location resolves to attacker-controlled external host",
                          trace, f"{ex.status} -> Location: {location} (host={dest_host})")
    return _rejected("open-redirect", "redirect did not honor attacker host", trace,
                     f"redirected to {dest_host!r}, not {attacker!r}")


# --------------------------------------------------------------------------- #
# Sensitive file / information disclosure
# --------------------------------------------------------------------------- #

_DEFAULT_MARKERS = [
    r"AKIA[0-9A-Z]{16}",                                 # AWS access key id
    (
        r"(?i)(aws_secret_access_key|aws_access_key_id|db_password|jwt_signing_key|"
        r"secret_key|signing_key|private_key|client_secret|api[_-]?key|password|passwd|token)"
        r"\s*[:=]\s*\S{4,}"
    ),
    r"(?i)(postgres|mysql|mongodb(\+srv)?|redis)://[^\s\"']+:[^\s\"']+@",  # DB URI w/ creds
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",  # JWT
]


def verify_sensitive_file(finding: dict, scope_checker=None, fetcher=None) -> VerifyResult:
    """Confirm only when a 200 body actually contains sensitive content.

    A 200 returning an HTML app shell is NOT a disclosure. Findings may override
    the content oracle via ``finding["markers"] = [regex, ...]``.
    """
    url = _finding_url(finding)
    if not url:
        return _skipped("sensitive-file", "no url in finding")

    markers = finding.get("markers") or _DEFAULT_MARKERS
    ex, body = _fetcher(fetcher, scope_checker).fetch(url, note="sensitive-file probe")
    trace = [ex]

    if ex.status != 200:
        return _rejected("sensitive-file", "non-200 response", trace, f"status {ex.status}")

    text = body.decode("utf-8", "replace")
    for pat in markers:
        m = re.search(pat, text)
        if m:
            hit = m.group(0)
            masked = hit[:6] + "…" if len(hit) > 8 else hit
            return _confirmed("sensitive-file",
                              "200 response body matched a secret-content pattern",
                              trace, f"matched {pat!r} (sample: {masked!r})")
    return _rejected("sensitive-file", "200 but no sensitive content pattern matched", trace)


# --------------------------------------------------------------------------- #
# Auth bypass / forced browse
# --------------------------------------------------------------------------- #

_LOGIN_SIGNALS = ("login", "sign in", "sign-in", "password", "unauthorized",
                  "forbidden", "please log in")


def verify_auth_bypass(finding: dict, scope_checker=None, fetcher=None) -> VerifyResult:
    """Confirm only when an UNauthenticated request to a privileged path returns
    200 AND a caller-supplied ``success_marker`` (authorized-only content) is
    present. Without a marker we skip rather than risk a false positive — a 200
    alone is never a confirmation.
    """
    url = _finding_url(finding)
    if not url:
        return _skipped("auth-bypass", "no url in finding")

    marker = finding.get("success_marker")
    if not marker:
        return _skipped("auth-bypass",
                        "no success_marker provided — cannot deterministically confirm a bypass")

    ex, body = _fetcher(fetcher, scope_checker).fetch(url, note="anon forced-browse")
    trace = [ex]

    if ex.status != 200:
        return _rejected("auth-bypass", "privileged path not reachable anonymously",
                         trace, f"status {ex.status}")

    text = body.decode("utf-8", "replace")
    low = text.lower()
    if str(marker) not in text:
        return _rejected("auth-bypass", "200 but privileged marker absent", trace,
                         f"marker {marker!r} not in anonymous response")
    if any(sig in low for sig in _LOGIN_SIGNALS):
        return _rejected("auth-bypass", "response looks like a login/denied page", trace)

    return _confirmed("auth-bypass",
                      "anonymous request returned 200 containing an authorized-only marker",
                      trace, f"privileged marker {marker!r} served without authentication")


# --------------------------------------------------------------------------- #
# IDOR / BOLA — two-identity differential
# --------------------------------------------------------------------------- #


def verify_idor(finding: dict, scope_checker=None, fetcher=None) -> VerifyResult:
    """Confirm a cross-tenant read with TWO identities and a victim marker.

    The attacker identity must fetch the victim's object and the victim's unique
    marker must be returned, AND an anonymous request for the same object must be
    denied (control), so a plain-public resource cannot masquerade as an
    access-control break. Without two identities + a marker we skip.
    """
    url = str(finding.get("victim_object_url") or _finding_url(finding)).strip()
    attacker_headers = finding.get("attacker_headers") or finding.get("identity_a")
    victim_marker = finding.get("victim_marker")

    if not url:
        return _skipped("idor", "no victim_object_url in finding")
    if not attacker_headers:
        return _skipped("idor", "no attacker identity (attacker_headers) provided")
    if not victim_marker:
        return _skipped("idor", "no victim_marker to prove cross-tenant read")

    f = _fetcher(fetcher, scope_checker)
    trace: list[HttpExchange] = []

    ex_a, body_a = f.fetch(url, headers=attacker_headers, note="attacker reads victim object")
    trace.append(ex_a)
    text_a = body_a.decode("utf-8", "replace")
    if ex_a.status != 200 or str(victim_marker) not in text_a:
        return _rejected("idor", "attacker could not read victim's object", trace,
                         f"status {ex_a.status}, victim marker present={str(victim_marker) in text_a}")

    ex_anon, body_anon = f.fetch(url, note="anon control")
    trace.append(ex_anon)
    anon_text = body_anon.decode("utf-8", "replace")
    if ex_anon.status == 200 and str(victim_marker) in anon_text:
        return _rejected("idor",
                         "object is public (anonymous read also succeeds) — not an access-control break",
                         trace)

    return _confirmed("idor",
                      "attacker identity read another tenant's object; anonymous access denied",
                      trace,
                      f"victim marker {victim_marker!r} returned to attacker (anon status {ex_anon.status})")


# --------------------------------------------------------------------------- #
# SQL injection
# --------------------------------------------------------------------------- #


def verify_sqli(finding: dict, scope_checker=None, fetcher=None) -> VerifyResult:
    """Error-based (preferred) or separated-distribution time-based oracle.

    The timing oracle confirms ONLY when ``min(sleep) > max(baseline)`` over
    repeated trials AND the median delta clears a conservative threshold — naive
    single-shot timing is the classic SQLi false positive.
    """
    url = _finding_url(finding)
    param = finding.get("param")
    if not url or not param:
        return _skipped("sqli", "sqli verifier needs both url and param")

    f = _fetcher(fetcher, scope_checker)
    trace: list[HttpExchange] = []

    # ---- Oracle 1: error-based (deterministic, preferred) --------------------
    sig = finding.get("error_signature")
    if sig:
        breaker = str(finding.get("breaker_payload") or "'")
        benign = str(finding.get("benign_value") or "1")
        ex_b, body_b = f.fetch(_set_param(url, param, breaker), note="sqli error breaker")
        ex_n, body_n = f.fetch(_set_param(url, param, benign), note="sqli benign baseline")
        trace += [ex_b, ex_n]
        in_breaker = str(sig) in body_b.decode("utf-8", "replace")
        in_benign = str(sig) in body_n.decode("utf-8", "replace")
        if in_breaker and not in_benign:
            return _confirmed("sqli",
                              "DB error signature appears only on the injection payload",
                              trace, f"signature {sig!r} surfaced by {breaker!r}")

    # ---- Oracle 2: time-based with separated distributions -------------------
    sleep_payload = finding.get("sleep_payload")
    if not sleep_payload:
        if sig:
            return _rejected("sqli", "error signature not reflected; no timing payload", trace)
        return _skipped("sqli", "no error_signature or sleep_payload to test")

    baseline_payload = str(finding.get("baseline_payload") or "1")
    sleep_seconds = float(finding.get("sleep_seconds") or 5)
    trials = int(finding.get("trials") or 3)

    sleep_ms: list[float] = []
    base_ms: list[float] = []
    for _ in range(trials):
        ex_s, _ = f.fetch(_set_param(url, param, str(sleep_payload)),
                          timeout=sleep_seconds * 3 + 10, note="sqli sleep trial")
        ex_b, _ = f.fetch(_set_param(url, param, baseline_payload), note="sqli baseline trial")
        trace += [ex_s, ex_b]
        if ex_s.status is not None:
            sleep_ms.append(ex_s.elapsed_ms)
        if ex_b.status is not None:
            base_ms.append(ex_b.elapsed_ms)

    if len(sleep_ms) < trials or len(base_ms) < trials:
        return _rejected("sqli", "requests failed during timing trials", trace)

    delta = median(sleep_ms) - median(base_ms)
    separated = min(sleep_ms) > max(base_ms)
    threshold = sleep_seconds * 1000 * 0.6  # 60% of the injected delay, conservative
    if separated and delta >= threshold:
        return _confirmed("sqli",
                          "time-based: sleep/baseline distributions fully separated across trials",
                          trace,
                          f"median delta {delta:.0f}ms >= {threshold:.0f}ms, min(sleep)>max(baseline)")
    return _rejected("sqli",
                     "timing distributions not cleanly separated — likely latency jitter",
                     trace, f"min(sleep)={min(sleep_ms):.0f} max(base)={max(base_ms):.0f}")


# --------------------------------------------------------------------------- #
# Blind bugs (SSRF / XXE / RCE / Log4Shell) — OOB callback correlation
# --------------------------------------------------------------------------- #


def verify_oob(finding: dict, scope_checker=None, fetcher=None) -> VerifyResult:
    """Confirm only when a recorded out-of-band interaction correlates to the
    injected marker. "We injected a payload and nothing called back" is never a
    confirmation. The finding must carry ``oob_payloads`` and
    ``oob_interactions`` (populated by the operator's collaborator).
    """
    raw_class = str(finding.get("vuln_class") or finding.get("vuln_type") or "ssrf").lower()
    cls = {"server-side request forgery": "ssrf", "xml external entity": "xxe",
           "command injection": "rce", "os command injection": "rce",
           "log4j": "log4shell"}.get(raw_class, raw_class)
    if cls not in ("ssrf", "xxe", "rce", "log4shell"):
        cls = "ssrf"

    payloads = finding.get("oob_payloads")
    interactions = finding.get("oob_interactions")
    if not payloads:
        return _skipped(cls, "no oob_payloads recorded (inject payloads first)")
    if not interactions:
        return _skipped(cls, "no oob_interactions recorded — no callback means no confirmation")

    markers = {str(p.get("marker")) for p in payloads if isinstance(p, dict) and p.get("marker")}
    for inter in interactions:
        if not isinstance(inter, dict):
            continue
        if str(inter.get("marker")) in markers:
            return _confirmed(
                cls,
                "out-of-band callback correlated to the injected marker",
                [],
                f"blind {cls} via {inter.get('protocol', 'unknown')} — marker {inter.get('marker')}",
            )
    return _rejected(cls, "no interaction correlated to the planted marker", [])
