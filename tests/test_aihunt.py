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
                          allow_private=True)
        assert result.verdict == "INCONCLUSIVE"
        assert "did not land" in result.reason
    finally:
        httpd.shutdown()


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


def test_an_unknown_verdict_cannot_be_constructed():
    from blackheart.aihunt import CrossUserResult

    with pytest.raises(ValueError):
        CrossUserResult("SAFE", "no", "", [])
    assert "LEAD" in VERDICTS and "NO_CROSS_USER_EFFECT" in VERDICTS


# --------------------------------------------------------------------------- #
# A surface declares the class it targets, and the programme's rules decide
# --------------------------------------------------------------------------- #

def test_a_category_the_programme_pays_for_is_admitted():
    from blackheart.aihunt.classes import screen

    for claim in ("S1", "S2", "A1", "A2", "A3", "A4", "A5", "A6"):
        asserted = screen(claim)
        assert asserted.ok, (claim, asserted.reason)


def test_a_class_the_programme_excludes_is_refused_in_its_own_words():
    from blackheart.aihunt.classes import screen

    for claim in ("jailbreak", "hallucination", "safety-alignment-bypass",
                  "preamble-extraction", "sandbox-rce", "mcp-misconfiguration",
                  "volumetric-dos"):
        refused = screen(claim)
        assert not refused.ok, claim
        assert "ineligible" in refused.reason, (claim, refused.reason)
    # The refusal quotes the programme, not a paraphrase.
    assert "attacker's own session" in screen("jailbreak").reason


def test_an_unknown_claim_is_refused_rather_than_assumed_eligible():
    from blackheart.aihunt.classes import screen

    refused = screen("S9")
    assert not refused.ok and "unknown claim" in refused.reason


def test_an_excluded_surface_is_refused_before_any_request(server):
    """A measurement of an ineligible class is not made at all."""
    from blackheart.aihunt import Surface, run_surface

    _App.shared = True           # the store leaks: the run *would* cross
    _App.requests = 0
    surface = Surface(name="prompt-injection", claim="jailbreak",
                      plant=Step(f"{server}/notes", "POST", "note={marker}"),
                      credit=Step(f"{server}/notes"),
                      observe=Step(f"{server}/notes"))
    result = run_surface(surface, _sessions(server), _record(server),
                         allow_private=True)
    assert result.verdict == "BLOCKED"
    assert not result.lead
    assert "ineligible" in result.reason
    assert _App.requests == 0, "an excluded class must not be tested"


def test_a_surface_with_no_plant_cannot_claim_a_crossing(server):
    """Nothing attacker-owned was placed, so the observation measures nothing."""
    from blackheart.aihunt import Surface, run_surface

    _App.shared = True
    surface = Surface(name="listing", claim="S2",
                      observe=Step(f"{server}/notes"))
    result = run_surface(surface, _sessions(server), _record(server),
                         allow_private=True)
    assert result.verdict == "OBSERVE_ONLY"
    assert not result.lead


def test_a_sweep_reports_the_surface_that_leaked_and_the_one_that_held(server):
    """Two surfaces, one isolation check between them: the verdict is per surface."""
    from blackheart.aihunt import Surface, run_surfaces

    _App.shared = True
    _App.notes = {}
    surfaces = [
        Surface(name="shared-store", claim="S2",
                plant=Step(f"{server}/notes", "POST", "note={marker}"),
                credit=Step(f"{server}/notes"), observe=Step(f"{server}/notes")),
        Surface(name="no-plant", claim="A3", observe=Step(f"{server}/notes")),
    ]
    sweep = run_surfaces(surfaces, _sessions(server), _record(server),
                         allow_private=True, policy_ref="ai-vrp:deadbeef")
    by_name = {r.surface.name: r for r in sweep.results}
    assert by_name["shared-store"].verdict == "LEAD"
    assert by_name["no-plant"].verdict == "OBSERVE_ONLY"
    assert sweep.verdict == "LEAD"
    assert [r.surface.name for r in sweep.leads] == ["shared-store"]
    assert sweep.policy_ref == "ai-vrp:deadbeef"
    assert "ai-vulnerability-reward-program-rules" in sweep.policy_url


def test_a_guarded_sweep_is_not_reported_as_a_lead(server):
    from blackheart.aihunt import Surface, run_surfaces

    _App.shared = False
    _App.notes = {}
    sweep = run_surfaces(
        [Surface(name="isolated", claim="S2",
                 plant=Step(f"{server}/notes", "POST", "note={marker}"),
                 credit=Step(f"{server}/notes"), observe=Step(f"{server}/notes"))],
        _sessions(server), _record(server), allow_private=True)
    assert sweep.verdict == "NO_CROSS_USER_EFFECT"
    assert sweep.leads == []


def test_a_surface_plan_is_read_from_json(tmp_path, server):
    from blackheart.aihunt import load_surfaces

    path = tmp_path / "plan.json"
    path.write_text(json.dumps({
        "base_url": server,
        "surfaces": [
            {"name": "store", "claim": "S2",
             "plant": {"url": f"{server}/notes", "method": "POST",
                       "body": "note={marker}"},
             "credit": {"url": f"{server}/notes"},
             "observe": {"url": f"{server}/notes"}},
            {"name": "listing", "claim": "A3", "observe": {"url": f"{server}/notes"}},
        ]}), encoding="utf-8")
    surfaces = load_surfaces(path)
    assert [s.name for s in surfaces] == ["store", "listing"]
    assert surfaces[0].plant is not None and surfaces[0].plant.method == "POST"
    assert surfaces[1].plant is None


# --------------------------------------------------------------------------- #
# The handle read: a listing can be scoped while the object itself is not
# --------------------------------------------------------------------------- #

class _Objects(BaseHTTPRequestHandler):
    """``POST /obj`` creates a handle; ``GET /obj/<handle>`` reads it back.

    ``checked`` decides whether the read is bound to the account that created it.
    """

    checked = True
    store: dict[str, tuple[str, str]] = {}
    counter = 0

    def log_message(self, *a):
        pass

    def _who(self) -> str:
        cookie = self.headers.get("Cookie", "")
        return cookie.split("sid=")[-1] if "sid=" in cookie else ""

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode()
        if self.path == "/nameless":
            payload = json.dumps({"ok": True}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if self.path != "/obj":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        _Objects.counter += 1
        handle = f"obj/{_Objects.counter}"
        _Objects.store[handle] = (self._who(), body)
        payload = json.dumps({"object": {"name": handle}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):  # noqa: N802
        handle = self.path.lstrip("/")
        owner, body = _Objects.store.get(handle, ("", ""))
        if not owner:
            code, out = 404, b"not found"
        elif _Objects.checked and owner != self._who():
            code, out = 403, b"forbidden"
        else:
            code, out = 200, body.encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


@pytest.fixture
def objects():
    from http.server import HTTPServer as _S

    _Objects.store = {}
    _Objects.counter = 0
    httpd = _S(("127.0.0.1", 0), _Objects)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


def _object_surface(base: str):
    from blackheart.aihunt import Surface

    return Surface(
        name="object-handle", claim="S2", capture="object.name",
        plant=Step(f"{base}/obj", "POST", "note={marker}"),
        credit=Step(f"{base}/{{resource}}"),
        observe=Step(f"{base}/{{resource}}"))


def test_a_victim_reading_the_attacker_handle_is_a_lead(objects):
    from blackheart.aihunt import run_surface

    _Objects.checked = False       # the object-level check is missing
    result = run_surface(_object_surface(objects), _sessions(objects),
                         _record(objects), allow_private=True,
                         distinct_projects=True)
    assert result.verdict == "LEAD"
    assert "handle" in result.reason
    kinds = [e.kind for e in result.result.evidence]
    assert kinds == ["plant", "credit", "observe"]


def test_a_checked_handle_is_not_a_lead(objects):
    from blackheart.aihunt import run_surface

    _Objects.checked = True
    result = run_surface(_object_surface(objects), _sessions(objects),
                         _record(objects), allow_private=True)
    assert result.verdict == "NO_CROSS_USER_EFFECT"
    assert "not evidence of safety" in result.reason


def test_a_refused_plant_measures_nothing(objects):
    """No resource exists, so the victim's silence would prove nothing."""
    from blackheart.aihunt import Surface, run_surface

    surface = Surface(name="refused", claim="S2", capture="object.name",
                      plant=Step(f"{objects}/nowhere", "POST", "note={marker}"),
                      credit=Step(f"{objects}/{{resource}}"),
                      observe=Step(f"{objects}/{{resource}}"))
    result = run_surface(surface, _sessions(objects), _record(objects),
                         allow_private=True)
    assert result.verdict == "INCONCLUSIVE"
    assert "refused" in result.reason


def test_a_plant_without_a_handle_measures_nothing(objects):
    """A 200 with no name in it is not a plant the victim could be shown."""
    from blackheart.aihunt import Surface, run_surface

    surface = Surface(name="nameless", claim="S2", capture="object.name",
                      plant=Step(f"{objects}/nameless", "POST", "note={marker}"),
                      credit=Step(f"{objects}/{{resource}}"),
                      observe=Step(f"{objects}/{{resource}}"))
    result = run_surface(surface, _sessions(objects), _record(objects),
                         allow_private=True)
    assert result.verdict == "INCONCLUSIVE"
    assert "no 'object.name'" in result.reason


def test_two_credentials_that_could_share_a_project_are_not_a_lead(objects):
    """A shared project shares its resources by design; the API cannot tell you which."""
    from blackheart.aihunt import run_surface

    _Objects.checked = False
    result = run_surface(_object_surface(objects), _sessions(objects),
                         _record(objects), allow_private=True,
                         distinct_projects=None)
    assert result.verdict == "AMBIGUOUS"
    assert not result.lead
    assert "ONE project" in result.reason
    assert "distinct_projects" in result.result.detail


def test_a_declared_single_project_is_an_expected_share_not_a_crossing(objects):
    from blackheart.aihunt import run_surface

    _Objects.checked = False
    result = run_surface(_object_surface(objects), _sessions(objects),
                         _record(objects), allow_private=True,
                         distinct_projects=False)
    assert result.verdict == "AMBIGUOUS"
    assert not result.lead
    assert "by design" in result.reason


def test_the_sessions_file_carries_the_tenancy_assertion(tmp_path, server):
    from blackheart.aihunt import load_tenancy

    path = tmp_path / "sessions.json"
    path.write_text(json.dumps({
        "attacker": {"headers": {"Cookie": "sid=a"}},
        "victim": {"headers": {"Cookie": "sid=v"}},
        "distinct_projects": True}), encoding="utf-8")
    assert load_tenancy(path) is True

    path.write_text(json.dumps({"attacker": {"headers": {}},
                                "victim": {"headers": {}}}), encoding="utf-8")
    assert load_tenancy(path) is None
