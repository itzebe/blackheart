"""A refusal is not a negative: a WAF that starts mid-run must read BLOCKED.

Measured on a live program: ten sensitive-path probes tripped the edge, every
later probe came back 403, and the run read as ten clean negatives. The wall is
now detected (a mitigation signature, or a refusal after this run already got an
answer), the remaining probes stop, and the result says it proves nothing.
"""

from datetime import datetime, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
import threading

from blackheart.models import AuthorizationRecord
from blackheart.web.probe import WebProbe

_VERIFIED_NOW = datetime.now(timezone.utc).isoformat()


def _record(base_url):
    return AuthorizationRecord(
        program="fixture", platform="local", target_url=base_url,
        scope_url=base_url + "/", checked_at=_VERIFIED_NOW,
        verified=True, evidence=["fixture"],
        program_active=True, safe_harbor=True, poc_required=True,
        nigerian_eligible=True, payout_feasible=True, zero_cost=True,
        assets={base_url: "AUTHORIZED"}, asset_classes={base_url: "AUTHORIZED"},
    )


class _Walled(BaseHTTPRequestHandler):
    """Answers the first ``ok`` requests, then challenges every one."""

    ok = 2
    seen = 0

    def log_message(self, *a):
        pass

    def do_GET(self):
        type(self).seen += 1
        if type(self).seen > type(self).ok:
            body = b"<title>Vercel Security Checkpoint</title>"
            self.send_response(403)
            self.send_header("x-vercel-mitigated", "challenge")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"<html>ok</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _PerPathRefusal(BaseHTTPRequestHandler):
    """A WAF rule on the sensitive paths only; the site itself keeps answering."""

    _BLOCKED_PATHS = ("/server-status", "/actuator/env", "/phpinfo.php", "/backup.sql")

    def log_message(self, *a):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        if path.startswith("/.") or path in self._BLOCKED_PATHS:
            body = b"<html>request blocked by rule</html>"
            self.send_response(403)
            self.send_header("cf-mitigated", "challenge")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"<html>ok</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _PlainRefusal(BaseHTTPRequestHandler):
    """Refuses everything with no mitigation signature -- a normal 403, not a wall."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"Forbidden"
        self.send_response(403)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _Clean(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = ("<html>%s</html>" % escape(self.path)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _serve(handler):
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    return server, base


def _probe(base):
    return WebProbe(_record(base), base, allow_private=True)


def test_a_wall_that_starts_mid_run_is_reported_blocked_not_clean():
    _Walled.seen = 0
    server, base = _serve(_Walled)
    try:
        results = _probe(base).probe_all(include=("xss", "cors", "files"))
    finally:
        server.shutdown()
    blocked = [r for r in results if r.kind == "blocked"]
    assert len(blocked) == 1
    assert blocked[0].blocked and not blocked[0].finding
    assert "refused this client" in blocked[0].detail
    # Every refusal is the edge talking, never a finding.
    assert all(not r.finding for r in results)
    assert all(r.blocked for r in results if r.status == 403)
    # The prober stopped at the wall instead of hammering the site.
    assert _Walled.seen <= 6


def test_a_plain_403_with_no_mitigation_signature_is_not_a_wall():
    server, base = _serve(_PlainRefusal)
    try:
        results = _probe(base).probe_all(include=("xss", "cors"))
    finally:
        server.shutdown()
    assert [r for r in results if r.kind == "blocked"] == []
    assert all(not r.blocked for r in results)
    assert all(not r.finding for r in results)


def test_a_normal_run_reports_no_block():
    server, base = _serve(_Clean)
    try:
        results = _probe(base).probe_all(include=("xss", "cors"))
    finally:
        server.shutdown()
    assert all(not r.blocked for r in results)
    assert all("blocked" in r.to_dict() for r in results)


def test_a_per_path_waf_refusal_does_not_end_the_run():
    """Measured on Route4Me: a Cloudflare rule refused /.git/config while the
    homepage kept answering 200. That is one refused request, not a blocked
    client, so the rest of the probes must still run."""
    server, base = _serve(_PerPathRefusal)
    try:
        results = _probe(base).probe_all(include=("files", "cors"))
    finally:
        server.shutdown()
    assert [r for r in results if r.kind == "blocked"] == []
    refused = [r for r in results if r.kind == "exposed-file" and r.blocked]
    assert refused, "a refused sensitive path must be marked blocked"
    assert all(not r.finding for r in refused)
    assert any(r.kind == "cors-credentials" for r in results), \
        "the run must continue past a per-path refusal"


class _BannedAgentOnly(BaseHTTPRequestHandler):
    """Cloudflare's shape: a banned User-Agent gets 403 'error code: 1010'."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        if (self.headers.get("User-Agent") or "").lower().startswith("python-urllib"):
            body = b"error code: 1010\n"
            self.send_response(403)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b'{"message":"API key is required"}'
        self.send_response(401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_the_client_sends_an_honest_user_agent_not_python_urllib():
    """Measured on api.range.org: urllib's default UA drew `error code: 1010`,
    which read as a clean negative. The client must identify itself."""
    server, base = _serve(_BannedAgentOnly)
    try:
        results = _probe(base).probe_all(include=("cors",))
    finally:
        server.shutdown()
    assert results[0].status == 401, "the request must reach the app, not the banned-UA rule"


class _CloudflareErrorPage(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"error code: 1010\n"
        self.send_response(403)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_a_cloudflare_error_page_is_a_mitigation_not_a_negative():
    server, base = _serve(_CloudflareErrorPage)
    try:
        results = _probe(base).probe_all(include=("files",))
    finally:
        server.shutdown()
    refused = [r for r in results if r.status == 403]
    assert refused and all(r.blocked for r in refused)
    assert all(not r.finding for r in results)
