"""The opted-in active probes, on a real local server.

A stored payload, an object read by another identity and a GraphQL schema are the
three classes a read-only GET cannot reach. Each has a vulnerable and a guarded
twin, and the guarded twin must not produce a lead.
"""

from __future__ import annotations

from datetime import datetime, timezone

import json
import threading
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from blackheart.authz import AuthorizationError
from blackheart.models import AuthorizationRecord
from blackheart.web.active import ActiveProbe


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
    leaky = True
    stored: dict = {}

    def log_message(self, *a):
        pass

    def _send(self, body: str, status: int = 200, content_type: str = "text/html"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode()
        if self.path == "/post":
            self.stored["bio"] = parse_qs(raw).get("bio", [""])[0]
            self._send("saved")
        elif self.path == "/graphql":
            if self.leaky:
                self._send(json.dumps(
                    {"data": {"__schema": {"queryType": {"name": "Query"},
                                           "types": [{"name": "User", "kind": "OBJECT"}]}}}),
                    content_type="application/json")
            else:
                self._send(json.dumps({"errors": [{"message": "introspection disabled"}]}),
                           status=400, content_type="application/json")
        else:
            self._send("not found", status=404)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/display":
            bio = self.stored.get("bio", "")
            self._send(bio if self.leaky else escape(bio))
        elif path == "/object":
            user = self.headers.get("X-User", "")
            if self.leaky or user == "alice":
                self._send("owner=alice secret-marker")
            else:
                self._send("denied", status=403)
        else:
            self._send("ok")


class _Leaky(_Base):
    leaky = True


class _Guarded(_Base):
    leaky = False


def _serve(handler):
    handler.stored = {}
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


@pytest.mark.parametrize("handler,expect", [(_Leaky, True), (_Guarded, False)])
def test_stored_xss_needs_the_submission_and_the_rendering_page(handler, expect):
    server, base = _serve(handler)
    try:
        probe = ActiveProbe(_record(base), base, allow_private=True)
        result = probe.stored_xss(base + "/post", "bio", base + "/display")
        assert result.finding is expect
        assert result.kind == "stored-xss"
        assert result.status == 200
    finally:
        server.shutdown()


@pytest.mark.parametrize("handler,expect", [(_Leaky, True), (_Guarded, False)])
def test_bola_compares_the_owner_with_a_second_identity(handler, expect):
    server, base = _serve(handler)
    try:
        probe = ActiveProbe(_record(base), base, allow_private=True,
                            headers={"X-User": "alice"})
        result = probe.bola(base + "/object", "secret-marker",
                            other_headers={"X-User": "bob"})
        assert result.finding is expect
        unauthenticated = probe.bola(base + "/object", "secret-marker")
        assert unauthenticated.finding is expect
    finally:
        server.shutdown()


def test_bola_without_a_marker_draws_no_conclusion():
    server, base = _serve(_Leaky)
    try:
        probe = ActiveProbe(_record(base), base, allow_private=True)
        result = probe.bola(base + "/object", "not-in-the-body")
        assert result.finding is False
        assert "no object-level conclusion" in result.detail
    finally:
        server.shutdown()


@pytest.mark.parametrize("handler,expect", [(_Leaky, True), (_Guarded, False)])
def test_graphql_introspection_is_a_lead_only_when_the_schema_answers(handler, expect):
    server, base = _serve(handler)
    try:
        probe = ActiveProbe(_record(base), base, allow_private=True)
        result = probe.graphql_introspection(base + "/graphql")
        assert result.finding is expect
        assert result.kind == "graphql-introspection"
    finally:
        server.shutdown()


def test_an_out_of_scope_asset_is_refused_before_the_post():
    server, base = _serve(_Leaky)
    try:
        other = AuthorizationRecord(
            program="x", platform="y", target_url="https://a.example",
            scope_url="https://a.example/",
            assets={"https://a.example": "AUTHORIZED"},
            asset_classes={"https://a.example": "AUTHORIZED"})
        probe = ActiveProbe(other, base, allow_private=True)
        with pytest.raises(AuthorizationError):
            probe.stored_xss(base + "/post", "bio", base + "/display")
        assert _Leaky.stored == {}
    finally:
        server.shutdown()


def test_every_probe_request_is_paced_through_the_governor(monkeypatch):
    """A live probe paces every request, so it can never become a load test.

    The pacer is the enforcement of the "no DoS" rule. Without this the probe is
    an unpaced HTTP client aimed at a production host.
    """
    from blackheart.web import active as active_module

    hosts: list[str] = []

    class Recording:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_paced(host: str):
        hosts.append(host)
        return Recording()

    monkeypatch.setattr(active_module, "paced", fake_paced)
    server, base = _serve(_Leaky)
    try:
        probe = ActiveProbe(_record(base), base, allow_private=True)
        probe.graphql_introspection()
    finally:
        server.shutdown()
    assert hosts == [urlsplit(base).netloc]
