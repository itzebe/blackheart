"""The two-account differential must discriminate, and must fail closed.

The fixture is a real loopback HTTP server with two accounts that cannot see each
other's notes (``guarded``) and a twin whose store is shared by everyone
(``vulnerable``) -- the same attack, one missing isolation check between them.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

import pytest

from blackheart.aihunt import (
    Plan,
    Session,
    Step,
    VERDICTS,
    load_plan,
    load_sessions,
    run_plan,
)
from blackheart.models import AuthorizationRecord


@pytest.fixture(autouse=True)
def _no_pacing(monkeypatch):
    # The governor exists to protect a real host; a loopback fixture is not one.
    monkeypatch.setenv("BLACKHEART_NOISE_PROFILE", "aggressive")


class _App(BaseHTTPRequestHandler):
    """Two accounts; ``shared`` decides whether one can see the other's notes."""

    shared = False
    notes: dict[str, list[str]] = {}
    requests = 0

    def log_message(self, *a):  # keep the test output clean
        pass

    def _who(self) -> str:
        cookie = self.headers.get("Cookie", "")
        return cookie.split("sid=")[-1] if "sid=" in cookie else ""

    def _bucket(self, who: str) -> list[str]:
        return _App.notes.setdefault("everyone" if _App.shared else who, [])

    def do_GET(self):  # noqa: N802 - http.server contract
        _App.requests += 1
        who = self._who()
        body = "\n".join(self._bucket(who)).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802 - http.server contract
        _App.requests += 1
        length = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(length).decode())
        who = self._who()
        for note in form.get("note", []):
            self._bucket(who).append(note)
        self.send_response(204)
        self.end_headers()


@pytest.fixture
def server():
    _App.notes = {}
    _App.requests = 0
    httpd = HTTPServer(("127.0.0.1", 0), _App)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


def _record(base_url: str) -> AuthorizationRecord:
    return AuthorizationRecord(
        program="fixture", platform="local", target_url=base_url,
        scope_url=base_url + "/",
        checked_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        verified=True, evidence=["fixture"],
        program_active=True, safe_harbor=True, poc_required=True,
        nigerian_eligible=True, payout_feasible=True, zero_cost=True,
        assets={base_url: "AUTHORIZED"}, asset_classes={base_url: "AUTHORIZED"},
    )


def _sessions(base_url: str) -> dict[str, Session]:
    return {
        "attacker": Session("attacker", {"Cookie": "sid=attacker-account"}),
        "victim": Session("victim", {"Cookie": "sid=victim-account"}),
    }


def _plan(base_url: str) -> Plan:
    return Plan(
        plant=Step(f"{base_url}/notes", "POST", "note={marker}"),
        observe=Step(f"{base_url}/notes"),
        credit=Step(f"{base_url}/notes"),
        base_url=base_url,
    )


def test_a_shared_store_shows_the_crossing_and_an_isolated_one_does_not(server):
    """The same attack, one missing isolation check between the two runs."""
    plan, sessions, record = _plan(server), _sessions(server), _record(server)

    _App.shared = True
    leaked = run_plan(plan, sessions, record, allow_private=True)
    assert leaked.verdict == "LEAD"
    assert leaked.lead and leaked.marker in "".join(
        e.snippet for e in leaked.evidence)

    _App.notes = {}
    _App.shared = False
    held = run_plan(plan, sessions, record, allow_private=True)
    assert held.verdict == "NO_CROSS_USER_EFFECT"
    assert not held.lead


def test_the_guarded_run_does_not_read_as_safe(server):
    """A probe that found nothing is a bounded negative, and says so."""
    _App.shared = False
    held = run_plan(_plan(server), _sessions(server), _record(server),
                    allow_private=True)
    assert "not evidence of safety" in held.reason
    assert held.verdict != "LEAD"


def test_one_account_is_not_two(server):
    """Two copies of one credential cannot demonstrate a cross-user effect."""
    one = {"Cookie": "sid=attacker-account"}
    sessions = {"attacker": Session("attacker", one),
                "victim": Session("victim", one)}
    before = _App.requests
    result = run_plan(_plan(server), sessions, _record(server), allow_private=True)
    assert result.verdict == "BLOCKED"
    assert "one account" in result.reason
    assert _App.requests == before, "a refused run must send no request"


def test_a_session_without_a_credential_is_refused(server):
    sessions = {"attacker": Session("attacker", {}),
                "victim": Session("victim", {"Cookie": "sid=victim-account"})}
    before = _App.requests
    result = run_plan(_plan(server), sessions, _record(server), allow_private=True)
    assert result.verdict == "BLOCKED"
    assert "no credential header" in result.reason
    assert _App.requests == before


def test_an_unauthorized_asset_sends_nothing(server):
    """The gate is the operator's declared asset, checked before the request."""
    record = _record(server)
    record.assets = {}
    record.asset_classes = {}
    before = _App.requests
    with pytest.raises(Exception):
        run_plan(_plan(server), _sessions(server), record, allow_private=True)
    assert _App.requests == before


def test_a_victim_that_already_sees_the_marker_is_inconclusive(server, monkeypatch):
    """A marker visible before the plant means the observation is not victim-specific."""
    _App.shared = True
    monkeypatch.setattr("blackheart.aihunt.secrets.token_hex", lambda _n: "fixed")
    sessions = _sessions(server)
    # The plant below writes the same marker the baseline will look for.
    _App.notes = {"everyone": ["blkaifixed"]}
    result = run_plan(_plan(server), sessions, _record(server), allow_private=True)
    assert result.verdict == "INCONCLUSIVE"
    assert "not victim-specific" in result.reason


def test_a_plant_that_did_not_land_is_inconclusive(server, monkeypatch):
    """If the attacker cannot see its own plant, the victim's silence proves nothing."""
    _App.shared = False
    monkeypatch.setattr("blackheart.aihunt.secrets.token_hex", lambda _n: "fixed")

    class _Blind(_App):
        def do_POST(self):  # noqa: N802 - accept and discard
            _App.requests += 1
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            self.send_response(204)
            self.end_headers()

    _Blind.notes = {}
    httpd = HTTPServer(("127.0.0.1", 0), _Blind)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_port}"
    try:
        result = run_plan(_plan(base), _sessions(base), _record(base),
                          allow_private=True, credit_timeout=0)
        assert result.verdict == "INCONCLUSIVE"
        assert "did not land" in result.reason
    finally:
        httpd.shutdown()


def test_a_write_that_lands_a_moment_later_is_not_lost():
    """Eventual consistency is not a failed plant; a bounded poll confirms it."""
    class _SecondRead(_App):
        credits = 0
        marker_holder: list[str] = []

        def do_POST(self):  # noqa: N802
            _App.requests += 1
            length = int(self.headers.get("Content-Length", "0"))
            form = parse_qs(self.rfile.read(length).decode())
            _SecondRead.marker_holder = list(form.get("note", []))
            self.send_response(204)
            self.end_headers()

        def do_GET(self):  # noqa: N802
            _App.requests += 1
            who = self._who()
            if who == "attacker-account" and _SecondRead.marker_holder:
                _SecondRead.credits += 1
                body = ("\n".join(_SecondRead.marker_holder)
                        if _SecondRead.credits >= 2 else "").encode()
            else:
                body = "\n".join(self._bucket(who)).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    _SecondRead.credits = 0
    _SecondRead.marker_holder = []
    _SecondRead.notes = {}
    _SecondRead.shared = False
    httpd = HTTPServer(("127.0.0.1", 0), _SecondRead)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_port}"
    try:
        result = run_plan(_plan(base), _sessions(base), _record(base),
                          allow_private=True, credit_timeout=2, credit_poll=0.01)
        assert result.verdict == "NO_CROSS_USER_EFFECT", result.reason
    finally:
        httpd.shutdown()


def test_two_credentials_of_one_account_are_refused(server):
    """A distinct key is not a distinct account; the operator can declare it."""
    sessions = {
        "attacker": Session("attacker", {"Cookie": "sid=key-a"}, account="acme"),
        "victim": Session("victim", {"Cookie": "sid=key-b"}, account="acme"),
    }
    before = _App.requests
    result = run_plan(_plan(server), sessions, _record(server), allow_private=True)
    assert result.verdict == "BLOCKED"
    assert "one account" in result.reason
    assert _App.requests == before


def test_evidence_carries_a_hash_and_a_time(server):
    _App.shared = True
    result = run_plan(_plan(server), _sessions(server), _record(server),
                      allow_private=True)
    kinds = [e.kind for e in result.evidence]
    assert kinds[:2] == ["baseline", "plant"]
    for item in result.evidence:
        assert len(item.sha256) == 64
        assert item.at.endswith("Z")


def test_the_plan_and_sessions_load_from_the_operator_s_files(tmp_path):
    plan_doc = {
        "plant": {"url": "https://example.test/notes", "method": "POST",
                  "body": "note={marker}"},
        "observe": {"url": "https://example.test/notes"},
        "credit": {"url": "https://example.test/notes"},
        "base_url": "https://example.test",
    }
    (tmp_path / "plan.json").write_text(json.dumps(plan_doc), encoding="utf-8")
    (tmp_path / "sessions.json").write_text(json.dumps({
        "attacker": {"headers": {"Cookie": "sid=a"}},
        "victim": {"headers": {"Cookie": "sid=b"}},
    }), encoding="utf-8")

    plan = load_plan(tmp_path / "plan.json")
    sessions = load_sessions(tmp_path / "sessions.json")
    assert plan.plant.method == "POST" and plan.observe.method == "GET"
    assert sessions["victim"].headers["Cookie"] == "sid=b"


def test_a_plan_missing_an_account_is_refused(tmp_path):
    (tmp_path / "sessions.json").write_text(
        json.dumps({"attacker": {"headers": {"Cookie": "sid=a"}}}), encoding="utf-8")
    with pytest.raises(ValueError, match="victim"):
        load_sessions(tmp_path / "sessions.json")


class _JsonApp(BaseHTTPRequestHandler):
    """A JSON API: a form-encoded write is refused, exactly as a real one is."""

    shared = False
    notes: dict[str, list[str]] = {}
    content_types: list[str] = []

    def log_message(self, *a):
        pass

    def _who(self) -> str:
        return self.headers.get("X-Account", "")

    def _bucket(self, who: str) -> list[str]:
        return _JsonApp.notes.setdefault("everyone" if _JsonApp.shared else who, [])

    def do_GET(self):  # noqa: N802 - http.server contract
        body = json.dumps(self._bucket(self._who())).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802 - http.server contract
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        ctype = self.headers.get("Content-Type", "")
        _JsonApp.content_types.append(ctype)
        if "application/json" not in ctype:
            body = b'{"error":"expected application/json"}'
            self.send_response(415)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        doc = json.loads(raw.decode())
        self._bucket(self._who()).append(doc.get("displayName", ""))
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _json_server():
    _JsonApp.notes = {}
    _JsonApp.content_types = []
    httpd = HTTPServer(("127.0.0.1", 0), _JsonApp)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_port}"


def _json_plan(base_url: str, content_type: str = "application/json") -> Plan:
    return Plan(
        plant=Step(f"{base_url}/resources", "POST",
                   '{"displayName": "{marker}"}', content_type),
        observe=Step(f"{base_url}/resources"),
        credit=Step(f"{base_url}/resources"),
        base_url=base_url,
    )


def _json_sessions() -> dict[str, Session]:
    return {
        "attacker": Session("attacker", {"X-Account": "account-a"}),
        "victim": Session("victim", {"X-Account": "account-b"}),
    }


def test_a_json_write_is_sent_as_json_and_discriminates():
    """The default form body cannot reach a JSON API; naming the type can."""
    httpd, base = _json_server()
    try:
        _JsonApp.shared = True
        leaked = run_plan(_json_plan(base), _json_sessions(), _record(base),
                          allow_private=True)
        assert leaked.verdict == "LEAD", leaked.reason
        assert _JsonApp.content_types == ["application/json"]

        _JsonApp.notes = {}
        _JsonApp.shared = False
        held = run_plan(_json_plan(base), _json_sessions(), _record(base),
                        allow_private=True)
        assert held.verdict == "NO_CROSS_USER_EFFECT"
    finally:
        httpd.shutdown()


def test_a_form_write_to_a_json_api_did_not_land():
    """Without the content type the write is refused, and that is INCONCLUSIVE."""
    httpd, base = _json_server()
    try:
        result = run_plan(_json_plan(base, ""), _json_sessions(), _record(base),
                          allow_private=True)
        assert result.verdict == "INCONCLUSIVE"
        assert "did not land" in result.reason
        assert _JsonApp.content_types == ["application/x-www-form-urlencoded"]
    finally:
        httpd.shutdown()


def test_an_unknown_verdict_cannot_be_constructed():
    from blackheart.aihunt import CrossUserResult

    with pytest.raises(ValueError):
        CrossUserResult("SAFE", "no", "", [])
    assert "LEAD" in VERDICTS and "NO_CROSS_USER_EFFECT" in VERDICTS
