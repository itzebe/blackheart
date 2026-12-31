"""A web lead is bound only when a second implementation and a control agree.

The vulnerable/guarded pair is the whole point: the same request must fire on
one origin and stay clean on the other. A re-run with no control is
``UNCONTROLLED``, two HTTP clients are one family (``REPRODUCED``, never
``VERIFIED``), and a browser is the only distinct family for a web finding.
"""

from datetime import datetime, timezone

import shutil
import threading
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from blackheart.models import AuthorizationRecord
from blackheart.web.probe import WebProbe, WebProbeResult
from blackheart.web.repro import (
    BLOCKED,
    CONTROL_ALSO_VULNERABLE,
    NOT_APPLICABLE,
    NOT_REPRODUCED,
    REPRODUCED,
    UNCONTROLLED,
    UNAVAILABLE,
    VERIFIED,
    reproduce,
)

HAS_CURL = bool(shutil.which("curl"))
from blackheart.web.js_runtime import chromium_ready

# A path is not a browser: some images ship /usr/bin/chromium as a snap stub that
# starts and never exits. The guard asks the binary, so a stub skips these tests
# instead of hanging them.
HAS_BROWSER = chromium_ready()[0]


_VERIFIED_NOW = datetime.now(timezone.utc).isoformat()


def _record(*urls):
    assets = {u: "AUTHORIZED" for u in urls}
    return AuthorizationRecord(
        program="fixture", platform="local", target_url=urls[0],
        scope_url=urls[0] + "/", checked_at=_VERIFIED_NOW,
        verified=True, evidence=["fixture"],
        program_active=True, safe_harbor=True, poc_required=True,
        nigerian_eligible=True, payout_feasible=True, zero_cost=True,
        assets=assets, asset_classes={u: "AUTHORIZED" for u in urls},
    )


class _Base(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _q(self):
        return parse_qs(urlsplit(self.path).query).get("q", [""])[0]


class _Vulnerable(_Base):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin", ""))
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(("<html>" + self._q() + "</html>").encode())


class _Guarded(_Base):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(("<html>" + escape(self._q()) + "</html>").encode())


class _Redirector(_Base):
    """An open redirect on one path, and nothing on the guarded origin."""

    def do_GET(self):
        target = self._q()
        if "evil.example" in target:
            self.send_response(302)
            self.send_header("Location", target)
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")


class _NoRedirector(_Base):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")


def _serve(handler):
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


def _lead(base, kind="reflected-xss", param="q"):
    probe = WebProbe(_record(base), base, param, allow_private=True)
    results = probe.probe_all(include=("xss",) if kind == "reflected-xss"
                              else ("redirect",))
    return next(r for r in results if r.kind == kind)


def test_the_target_fires_and_the_control_does_not():
    """The bound rung: same request, second implementation, clean control."""
    vuln, vurl = _serve(_Vulnerable)
    ctrl, curl_ = _serve(_Guarded)
    try:
        lead = _lead(vurl)
        assert lead.finding
        out = reproduce(lead, _record(vurl, curl_), control_url=curl_,
                        allow_private=True)
    finally:
        vuln.shutdown()
        ctrl.shutdown()
    assert out.target_signal is True
    assert out.control_signal is False
    assert out.verdict == REPRODUCED
    assert out.bound is True
    assert out.family == "http-client"
    # Two HTTP clients are one family: a re-run is not an independent verification.
    assert out.distinct_family is False


def test_a_control_that_also_fires_proves_nothing():
    vuln, vurl = _serve(_Vulnerable)
    ctrl, curl_ = _serve(_Vulnerable)
    try:
        out = reproduce(_lead(vurl), _record(vurl, curl_), control_url=curl_,
                        allow_private=True)
    finally:
        vuln.shutdown()
        ctrl.shutdown()
    assert out.verdict == CONTROL_ALSO_VULNERABLE
    assert out.bound is False


def test_a_lead_the_second_implementation_cannot_see_is_not_reproduced():
    guarded, gurl = _serve(_Guarded)
    ctrl, curl_ = _serve(_Guarded)
    try:
        lead = WebProbeResult("reflected-xss", f"{gurl}/?q=blk9c1f<svg/onload=blk>",
                              True, 200, True, "claimed by a first pass")
        out = reproduce(lead, _record(gurl, curl_), control_url=curl_,
                        allow_private=True)
    finally:
        guarded.shutdown()
        ctrl.shutdown()
    assert out.target_signal is False
    assert out.verdict == NOT_REPRODUCED


def test_no_control_is_not_a_reproduction():
    vuln, vurl = _serve(_Vulnerable)
    try:
        out = reproduce(_lead(vurl), _record(vurl), allow_private=True)
    finally:
        vuln.shutdown()
    assert out.target_signal is True
    assert out.verdict == UNCONTROLLED
    assert out.bound is False
    assert "not a bound reproduction" in out.detail


def test_an_out_of_scope_target_is_refused_before_the_request():
    vuln, vurl = _serve(_Vulnerable)
    other, ourl = _serve(_Guarded)
    try:
        out = reproduce(_lead(vurl), _record(ourl), allow_private=True)
    finally:
        vuln.shutdown()
        other.shutdown()
    assert out.verdict == BLOCKED
    assert "gate refused" in out.detail


def test_a_control_outside_the_scope_is_refused_too():
    vuln, vurl = _serve(_Vulnerable)
    other, ourl = _serve(_Guarded)
    try:
        out = reproduce(_lead(vurl), _record(vurl), control_url=ourl,
                        allow_private=True)
    finally:
        vuln.shutdown()
        other.shutdown()
    assert out.verdict == BLOCKED


@pytest.mark.skipif(not HAS_CURL, reason="curl is not installed")
def test_curl_is_a_second_implementation_of_the_same_family():
    vuln, vurl = _serve(_Vulnerable)
    ctrl, curl_ = _serve(_Guarded)
    try:
        out = reproduce(_lead(vurl), _record(vurl, curl_), control_url=curl_,
                        allow_private=True, engine="curl")
    finally:
        vuln.shutdown()
        ctrl.shutdown()
    assert out.verdict == REPRODUCED
    assert out.family == "http-client"
    assert out.distinct_family is False


def test_an_open_redirect_is_reproduced_against_its_control():
    vuln, vurl = _serve(_Redirector)
    ctrl, curl_ = _serve(_NoRedirector)
    try:
        lead = _lead(vurl, kind="open-redirect")
        assert lead.finding
        out = reproduce(lead, _record(vurl, curl_), control_url=curl_,
                        allow_private=True)
    finally:
        vuln.shutdown()
        ctrl.shutdown()
    assert out.verdict == REPRODUCED


@pytest.mark.skipif(not HAS_BROWSER, reason="no chromium/chrome binary")
def test_a_browser_is_a_distinct_family_and_verifies():
    """The browser parses the payload into an element; that is the XSS condition."""
    vuln, vurl = _serve(_Vulnerable)
    ctrl, curl_ = _serve(_Guarded)
    try:
        out = reproduce(_lead(vurl), _record(vurl, curl_), control_url=curl_,
                        allow_private=True, engine="chromium")
        if out.verdict == UNAVAILABLE:
            pytest.skip(f"this host's browser cannot capture: {out.detail}")
        guarded_lead = WebProbeResult(
            "reflected-xss", f"{curl_}/?q=blk9c1f<svg/onload=blk>", True, 200, True, "")
        miss = reproduce(guarded_lead, _record(curl_), allow_private=True,
                         engine="chromium")
    finally:
        vuln.shutdown()
        ctrl.shutdown()
    assert out.family == "browser-dom"
    assert out.distinct_family is True
    assert out.verdict == VERIFIED
    assert miss.target_signal is False
    assert miss.verdict == NOT_REPRODUCED


def test_a_browser_is_not_applied_to_a_family_it_cannot_judge():
    vuln, vurl = _serve(_Redirector)
    try:
        lead = WebProbeResult("open-redirect", f"{vurl}/?q=https://evil.example/x",
                              True, 302, True, "")
        out = reproduce(lead, _record(vurl), allow_private=True, engine="chromium")
    finally:
        vuln.shutdown()
    assert out.verdict == NOT_APPLICABLE


def test_an_unknown_engine_is_refused():
    lead = WebProbeResult("reflected-xss", "https://example.invalid/?q=x", True, 200, True, "")
    with pytest.raises(ValueError):
        reproduce(lead, None, engine="wget")


def test_a_reproduced_lead_is_recorded_with_its_control(tmp_path):
    """The record carries the reproduction, and confirmation is still refused."""
    from blackheart.evidence import EvidenceStore
    from blackheart.findings import FindingRepository
    from blackheart.web.record import record_web_results

    vuln, vurl = _serve(_Vulnerable)
    ctrl, curl_ = _serve(_Guarded)
    try:
        lead = _lead(vurl)
        rec = _record(vurl, curl_)
        out = reproduce(lead, rec, control_url=curl_, allow_private=True)
        store = EvidenceStore(tmp_path / "evidence")
        lead_ev = store.put_json(lead.to_dict(), kind="web-reflected-xss",
                                 description="probe", metadata={})
        repro_ev = store.put_json(out.to_dict(), kind="web-repro-reflected-xss",
                                  description="reproduction", metadata={})
        assert repro_ev.evidence_id
        repo = FindingRepository(tmp_path / "findings", "findings")
        recorded = record_web_results(
            repo, [lead], target=vurl,
            evidence_ids={id(lead): lead_ev.evidence_id},
            authorization="fixture", reproductions={id(lead): out},
            reproduction_evidence={id(lead): repro_ev.evidence_id})
    finally:
        vuln.shutdown()
        ctrl.shutdown()

    record = recorded[0].record
    assert record is not None
    assert record.execution_result == "REPRODUCED"
    assert record.verification_result == REPRODUCED
    assert record.deployment_truth["reproduction"]["control_url"] == curl_
    assert record.deployment_truth["reproduction"]["verdict"] == REPRODUCED
    # Both exchanges are resolvable from the record, not just the first one.
    assert len(record.evidence_ids) == 2
    # A reproduction is not a confirmation: the gate still names what is missing.
    assert record.status != "CONFIRMED"
    assert record.missing_confirmation_fields()
    assert record.confirm() is False
