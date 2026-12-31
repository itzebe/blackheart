"""The read-only probe families added for web programs, on a real local server.

Each vulnerable fixture leaks exactly one thing and its guarded twin closes that
one thing, so a probe that fires on both (a false positive) and a probe that fires
on neither (a dead probe) both fail.
"""

from __future__ import annotations

from datetime import datetime, timezone

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from blackheart.models import AuthorizationRecord
from blackheart.web.probe import WebProbe, WebProbeResult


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


class _Base(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _html(self, body: str, extra: dict | None = None):
        self.send_response(200)
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())


class _Leaky(_Base):
    def do_GET(self):
        if self.path == "/.git/config":
            self._html("[core]\n\trepositoryformatversion = 0\n")
        elif self.path == "/.env":
            self._html("APP_KEY=base64:secret\n")
        else:
            self._html(
                f"<html>host={self.headers.get('Host', '')}</html>"
                '<form method="post" action="/save"><input name="x"></form>',
                {"Set-Cookie": "sid=abc; Path=/",
                 # A reflected host is a cache-poisoning finding only when a
                 # shared cache may store the answer, so the leaky twin declares
                 # itself cacheable.
                 "Cache-Control": "public, max-age=60"})

    do_POST = do_GET


class _Guarded(_Base):
    def do_GET(self):
        self._html(
            "<html>host=app.example</html>"
            '<form method="post" action="/save">'
            '<input type="hidden" name="csrf_token" value="t"></form>',
            {"Set-Cookie": "sid=abc; Path=/; SameSite=Lax"})

    do_POST = do_GET


def _serve(handler):
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


@pytest.mark.parametrize("handler,expect", [(_Leaky, True), (_Guarded, False)])
def test_the_new_read_only_families_fire_only_on_the_leaky_twin(handler, expect):
    server, base = _serve(handler)
    try:
        results = WebProbe(_record(base), base, allow_private=True).probe_all(
            include=("files", "host-header", "csrf"))
        by_kind = {}
        for result in results:
            by_kind.setdefault(result.kind, []).append(result)
        assert any(r.finding for r in by_kind["exposed-file"]) is expect
        assert by_kind["host-header-injection"][0].finding is expect
        assert bool(by_kind.get("csrf-missing-token")) is expect
    finally:
        server.shutdown()


def test_an_unknown_probe_family_is_refused_not_silently_skipped():
    with pytest.raises(ValueError):
        WebProbe(_record("https://app.example"), "https://app.example").probe_all(
            include=("xss", "typo"))


def test_the_default_run_does_not_touch_the_new_families(monkeypatch):
    probe = WebProbe(_record("https://app.example"), "https://app.example")
    calls: list[str] = []

    def record(name):
        def _probe(self):
            calls.append(name)
            return []
        return _probe

    for name in ("host_header_injection", "csrf_protection"):
        monkeypatch.setattr(WebProbe, name, record(name))
    for name in ("reflected_xss", "open_redirect", "cors_credentials",
                 "sql_injection", "ssrf"):
        monkeypatch.setattr(
            WebProbe, name,
            lambda self: WebProbeResult("stub", "https://app.example", False))

    probe.probe_all()
    assert calls == []

