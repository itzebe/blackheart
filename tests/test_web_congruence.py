"""Authorization congruence, on a real local server.

The fixture is the bug shape rather than a metaphor: the authorization check is
an exact match on the canonical path, and the router normalises afterwards. So
``/obj/1`` is gated and ``/obj/1/`` is not -- which is what a framework does when
the auth middleware runs before the router rewrites the path.

Every vulnerable resource has a guarded twin that normalises *first* and gates
the result, and the guarded twin must produce no lead.
"""

from __future__ import annotations

from datetime import datetime, timezone

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from blackheart.models import AuthorizationRecord
from blackheart.web.congruence import (
    BOLA,
    BLOCKED,
    BYPASS,
    CONGRUENT,
    INCONSISTENT,
    NORMALISED,
    UNSUPPORTED,
    VOLATILE,
    _covered_by,
    congruence,
    path_variants,
)

ROOT = Path(__file__).resolve().parents[1]


_VERIFIED_NOW = datetime.now(timezone.utc).isoformat()


def _record(base_url: str, *urls: str) -> AuthorizationRecord:
    assets = {base_url: "AUTHORIZED"}
    assets.update({u: "AUTHORIZED" for u in urls})
    return AuthorizationRecord(
        program="fixture", platform="local", target_url=base_url,
        scope_url=base_url + "/", checked_at=_VERIFIED_NOW,
        verified=True, evidence=["fixture"],
        program_active=True, safe_harbor=True, poc_required=True,
        nigerian_eligible=True, payout_feasible=True, zero_cost=True,
        assets=assets, asset_classes=dict(assets),
    )


def _normalise(path: str) -> str:
    from urllib.parse import unquote
    path = unquote(path).replace("/./", "/").replace("//", "/")
    path = path.rstrip(";").rstrip(".")
    return path.rstrip("/") or "/"


class _Base(BaseHTTPRequestHandler):
    leaky: bool = False
    counter: int = 0

    def log_message(self, *args):  # noqa: ANN002 - quiet fixture
        pass

    def _send(self, body: str, status: int = 200, location: str = "") -> None:
        payload = body.encode()
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler contract
        self._dispatch()

    def do_HEAD(self):  # noqa: N802 - BaseHTTPRequestHandler contract
        self._dispatch()

    def do_POST(self):  # noqa: N802 - BaseHTTPRequestHandler contract
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self._dispatch()

    def _dispatch(self) -> None:
        raw = urlsplit(self.path)
        path = raw.path
        user = self.headers.get("X-User", "")
        override = (self.headers.get("X-Original-URL")
                    or self.headers.get("X-Rewrite-URL") or "")
        target = _normalise(urlsplit(override).path) if override else _normalise(path)

        # The leaky twin: the gate is an exact match on the spelling the router
        # has not rewritten yet. The guarded twin normalises first, then gates.
        if self.leaky:
            gated = path == "/obj/1" or (path == "/obj/2" and user == "")
            owns = user == "alice"
        else:
            gated = target in ("/obj/1", "/obj/2")
            owns = user == "alice"

        if target in ("/obj/1", "/obj/2"):
            if gated and not owns:
                return self._send("denied", 403)
            return self._send("owner=alice secret-marker")

        if target == "/headonly":
            # Leaky: a static layer answers HEAD before the gate sees it.
            if self.leaky and self.command == "HEAD":
                return self._send("owner=alice secret-marker")
            if user != "alice":
                return self._send("denied", 403)
            return self._send("owner=alice secret-marker")

        if target == "/nohd":
            if self.command == "HEAD":
                return self._send("", 405)
            return self._send("ok")

        if target == "/go/1":
            return self._send("", 301, location="/obj/1")

        if target == "/volatile":
            type(self).counter += 1
            return self._send(f"value-{type(self).counter}")

        return self._send("not found", 404)


class _Leaky(_Base):
    leaky = True


class _Guarded(_Base):
    leaky = False


@pytest.fixture(scope="module")
def servers():
    made = {}
    for name, handler in (("leaky", _Leaky), ("guarded", _Guarded)):
        server = HTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        made[name] = (server, f"http://127.0.0.1:{server.server_port}")
    yield made
    for server, _ in made.values():
        server.shutdown()
        server.server_close()


def _run(server_url: str, path: str, **kwargs):
    url = server_url + path
    return congruence(_record(server_url, url), url,
                      allow_private=True, timeout=5.0, **kwargs)


def test_a_path_variant_that_skips_the_gate_is_a_bypass(servers):
    _, base = servers["leaky"]
    report = _run(base, "/obj/1", axes=("path",), marker="secret-marker")
    bypasses = [r for r in report.results if r.verdict == BYPASS]
    assert bypasses, report.to_dict()
    lead = bypasses[0]
    assert lead.finding is True
    assert lead.axis == "path"
    # The report names both spellings, which is the reproduction.
    assert "/obj/1" in lead.canonical or "/obj/1" in lead.variant
    assert lead.variant != lead.canonical


def test_the_guarded_twin_is_congruent(servers):
    _, base = servers["guarded"]
    report = _run(base, "/obj/1", axes=("path", "method", "header"),
                  marker="secret-marker")
    assert report.leads == [], [r.to_dict() for r in report.leads]
    assert report.counts()[BYPASS] == 0


def test_head_is_gated_like_the_get_it_stands_in_for(servers):
    _, base = servers["leaky"]
    report = _run(base, "/headonly", axes=("method",), marker="secret-marker")
    heads = [r for r in report.results if r.axis == "method" and r.verdict == BYPASS]
    assert heads, report.to_dict()
    assert "HEAD" in heads[0].variant


def test_the_guarded_twin_gates_head_too(servers):
    _, base = servers["guarded"]
    report = _run(base, "/headonly", axes=("method",), marker="secret-marker")
    assert report.leads == []


def test_a_rewrite_header_that_bypasses_the_gate_is_a_bypass(servers):
    _, base = servers["leaky"]
    report = _run(base, "/obj/1", axes=("header",), marker="secret-marker")
    leads = [r for r in report.results if r.verdict == BYPASS]
    assert leads, report.to_dict()
    assert leads[0].axis == "header"
    assert "X-Original-URL" in leads[0].variant or "X-Rewrite-URL" in leads[0].variant


def test_a_second_identity_reading_the_same_object_is_bola(servers):
    _, base = servers["leaky"]
    report = _run(base, "/obj/2", axes=(), marker="secret-marker",
                  headers={"X-User": "alice"}, other_headers={"X-User": "bob"})
    assert [r.verdict for r in report.results] == [BOLA]
    assert report.results[0].finding is True


def test_the_guarded_twin_separates_the_two_identities(servers):
    _, base = servers["guarded"]
    report = _run(base, "/obj/2", axes=(), marker="secret-marker",
                  headers={"X-User": "alice"}, other_headers={"X-User": "bob"})
    assert [r.verdict for r in report.results] == [CONGRUENT]
    assert report.leads == []


def test_a_volatile_response_is_not_a_lead(servers):
    _, base = servers["leaky"]
    report = _run(base, "/volatile", axes=("path",))
    assert report.leads == []
    assert report.counts()[VOLATILE] >= 1
    assert all(r.detail for r in report.results)


def test_a_redirect_to_the_same_resource_is_normalisation(servers):
    _, base = servers["guarded"]
    report = _run(base, "/go/1", axes=("path",))
    verdicts = {r.verdict for r in report.results}
    assert NORMALISED in verdicts, report.to_dict()
    assert BYPASS not in verdicts


def test_a_method_the_endpoint_does_not_implement_is_unsupported(servers):
    _, base = servers["guarded"]
    report = _run(base, "/nohd", axes=("method",))
    assert UNSUPPORTED in {r.verdict for r in report.results}
    assert report.leads == []


def test_a_variant_that_is_not_a_spelling_of_the_resource_is_refused():
    assert _covered_by("http://h/obj/1/", "http://h/obj/1") == (True, "")
    assert _covered_by("http://h/obj/%31", "http://h/obj/1") == (True, "")
    for variant in ("http://h/obj/2", "http://h/obj/1?a=1", "http://other/obj/1",
                    "http://h/obj/../etc/passwd", "http://h/obj/1/..;/admin"):
        ok, why = _covered_by(variant, "http://h/obj/1")
        assert ok is False, (variant, why)
        assert why


def test_an_unauthorized_resource_sends_nothing(servers):
    _, base = servers["leaky"]
    # The record authorizes a *different* path, so the declared resource itself
    # is out of scope and no variant may inherit anything.
    report = congruence(_record(base, base + "/other"), base + "/obj/1",
                        allow_private=True, timeout=5.0, axes=("path",))
    assert report.results
    assert report.sent == 0
    assert all(r.verdict == BLOCKED and not r.sent for r in report.results)


def test_a_declared_exclusion_still_refuses_a_variant(servers):
    _, base = servers["leaky"]
    record = _record(base, base + "/obj/1")
    record.scope_patterns = [base + "/"]
    record.scope_exclusions = [base + "/obj/1/"]
    report = congruence(record, base + "/obj/1", allow_private=True, timeout=5.0,
                        axes=("path",), marker="secret-marker")
    blocked = [r for r in report.results if r.verdict == BLOCKED]
    assert blocked, report.to_dict()
    assert all(not r.sent for r in blocked)


def test_an_unverified_record_refuses_every_request(servers):
    _, base = servers["leaky"]
    record = _record(base)
    record.verified = False
    report = congruence(record, base + "/obj/1", allow_private=True, timeout=5.0)
    assert report.results
    assert report.sent == 0
    assert all(r.verdict == BLOCKED for r in report.results)


def test_two_allowed_responses_that_differ_are_not_a_bypass(servers):
    _, base = servers["guarded"]
    # /volatile is allowed both times and differs; with replicate=1 the repeat
    # check is off, so the difference is seen and must be labelled INCONSISTENT.
    report = _run(base, "/volatile", axes=("path",), replicate=1)
    assert BYPASS not in {r.verdict for r in report.results}
    assert INCONSISTENT in {r.verdict for r in report.results}
    assert report.leads == []


def test_path_variants_are_pure_and_preserve_the_query():
    variants = path_variants("https://example.test/a/b?x=1")
    urls = {v.url for v in variants}
    assert "https://example.test/a/b/?x=1" in urls
    assert "https://example.test/a//b?x=1" in urls
    assert all("x=1" in u for u in urls)
    assert path_variants("https://example.test/") == []


def test_cli_reports_a_bypass_and_refuses_without_authorization(servers, tmp_path):
    _, base = servers["leaky"]
    record = tmp_path / "auth.json"
    record.write_text(json.dumps({
        "program": "fixture", "platform": "local", "target_url": base,
        "scope_url": base + "/", "checked_at": _VERIFIED_NOW,
        "verified": True, "evidence": ["fixture"], "program_active": True,
        "safe_harbor": True, "poc_required": True, "nigerian_eligible": True,
        "payout_feasible": True, "zero_cost": True,
        "assets": {base: "AUTHORIZED", base + "/obj/1": "AUTHORIZED"},
        "asset_classes": {base: "AUTHORIZED", base + "/obj/1": "AUTHORIZED"},
    }), encoding="utf-8")
    ok = subprocess.run(
        [sys.executable, "-m", "blackheart", "web-congruence", base + "/obj/1",
         "--authorization", str(record), "--allow-private", "--axes", "path",
         "--marker", "secret-marker", "--json"],
        cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert ok.returncode == 0, ok.stderr
    payload = json.loads(ok.stdout)
    assert payload["leads"] >= 1
    assert any(r["verdict"] == BYPASS and r["finding"] for r in payload["results"])

    missing = subprocess.run(
        [sys.executable, "-m", "blackheart", "web-congruence", base + "/obj/1",
         "--json"],
        cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert missing.returncode == 2
    assert "authorization" in missing.stderr.lower()
