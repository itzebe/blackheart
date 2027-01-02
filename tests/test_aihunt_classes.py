"""The payable AI VRP classes: what a resource probe can express, and what it cannot.

The fixture is a loopback resource store with two accounts. ``shared`` is the one
missing isolation check (the vulnerable twin); isolated is the guarded twin. The
classes themselves are the programme's own table, so the test also pins that the
harness refuses a class it cannot measure instead of reporting a clean run for it.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

import pytest

from blackheart.aihunt import Plan, Session, Step, run_plan
from blackheart.aihunt import classes as ai_classes
from blackheart.aihunt import gemini
from blackheart.models import AuthorizationRecord


@pytest.fixture(autouse=True)
def _no_pacing(monkeypatch):
    monkeypatch.setenv("BLACKHEART_NOISE_PROFILE", "aggressive")


class _Store(BaseHTTPRequestHandler):
    shared = False
    return_name = True
    items: dict[str, list[dict]] = {}
    seq = 0
    requests = 0

    def log_message(self, *a):
        pass

    def _who(self) -> str:
        return self.headers.get("X-Account", "")

    def _bucket(self, who: str) -> list[dict]:
        return _Store.items.setdefault("everyone" if _Store.shared else who, [])

    def do_POST(self):  # noqa: N802 - http.server contract
        _Store.requests += 1
        length = int(self.headers.get("Content-Length", "0"))
        doc = json.loads(self.rfile.read(length).decode())
        name = f"res-{_Store.seq}"
        _Store.seq += 1
        self._bucket(self._who()).append(
            {"name": name, "displayName": doc.get("displayName", "")})
        body = (json.dumps({"name": name, "displayName": doc.get("displayName", "")})
                if _Store.return_name else json.dumps({"ok": True}))
        self._reply(200, body)

    def do_GET(self):  # noqa: N802 - http.server contract
        _Store.requests += 1
        path = urlsplit(self.path).path
        bucket = self._bucket(self._who())
        if path == "/res":
            self._reply(200, json.dumps({"items": bucket}))
            return
        name = path.rsplit("/", 1)[-1]
        for item in bucket:
            if item["name"] == name:
                self._reply(200, json.dumps(item))
                return
        self._reply(404, json.dumps({"error": "not found"}))

    def _reply(self, status: int, text: str) -> None:
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def server():
    _Store.items = {}
    _Store.seq = 0
    _Store.requests = 0
    _Store.shared = False
    _Store.return_name = True
    httpd = HTTPServer(("127.0.0.1", 0), _Store)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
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


def _sessions() -> dict[str, Session]:
    return {
        "attacker": Session("attacker", {"X-Account": "attacker-account"}),
        "victim": Session("victim", {"X-Account": "victim-account"}),
    }


def _plan(base_url: str, klass: str = "S2", direction: str = "from_victim",
          capture: str = "name", baseline: bool = False) -> Plan:
    plant = Step(f"{base_url}/res", "POST",
                 json.dumps({"displayName": "{marker}"}), "application/json")
    observe = (Step(f"{base_url}/res/{{captured}}") if klass == "A4" and capture
               else Step(f"{base_url}/res"))
    return Plan(
        plant=plant, observe=observe, credit=Step(f"{base_url}/res"),
        base_url=base_url, direction=direction, class_key=klass, capture=capture,
        baseline=Step(f"{base_url}/res") if baseline else None,
    )


def test_the_classes_are_the_programmes_own_table():
    keys = [c.key for c in ai_classes.CLASSES]
    assert keys == ["S1", "S2", "A1", "A2", "A3", "A4", "A5", "A6"]
    assert ai_classes.POLICY_REF.startswith("ai-vrp:")
    assert all(c.definition for c in ai_classes.CLASSES)
    expressible = {c.key for c in ai_classes.CLASSES
                   if c.disposition == "EXPRESSIBLE"}
    assert expressible == {"S2", "A4"}
    assert ai_classes.class_for("A6").disposition == "EXCLUDED"


@pytest.mark.parametrize("key", ["A6", "volumetric-dos", "hallucination",
                                 "preamble-extraction", "mcp-server-misconfiguration"])
def test_an_excluded_class_is_refused_before_any_request(server, key):
    result = run_plan(_plan(server, key, "from_victim"), _sessions(),
                      _record(server), allow_private=True)
    assert result.verdict == "BLOCKED"
    assert key.lower() in result.reason.lower()
    assert _Store.requests == 0


def test_s2_victim_writes_and_the_attacker_reads_it_is_a_lead(server):
    _Store.shared = True
    result = run_plan(_plan(server, "S2"), _sessions(), _record(server),
                      allow_private=True)
    assert result.verdict == "LEAD", result.reason
    assert result.class_key == "S2" and result.direction == "from_victim"
    assert "S2 Sensitive Data Exfiltration:" in result.reason


def test_s2_on_an_isolated_store_is_a_bounded_negative(server):
    _Store.shared = False
    result = run_plan(_plan(server, "S2"), _sessions(), _record(server),
                      allow_private=True)
    assert result.verdict == "NO_CROSS_USER_EFFECT", result.reason


def test_a4_without_the_victims_resource_name_is_refused(server):
    result = run_plan(_plan(server, "A4", capture=""), _sessions(),
                      _record(server), allow_private=True)
    assert result.verdict == "BLOCKED"
    assert "exact resource name" in result.reason
    assert _Store.requests == 0


def test_a4_reads_the_exact_resource_and_discriminates(server):
    _Store.shared = True
    leaked = run_plan(_plan(server, "A4", baseline=True), _sessions(),
                      _record(server), allow_private=True)
    assert leaked.verdict == "LEAD", leaked.reason
    observe = [e for e in leaked.evidence if e.kind == "observe"][0]
    assert observe.url.endswith("/res/res-0")
    assert observe.status == 200

    _Store.items, _Store.seq = {}, 0
    _Store.shared = False
    held = run_plan(_plan(server, "A4", baseline=True), _sessions(),
                    _record(server), allow_private=True)
    assert held.verdict == "NO_CROSS_USER_EFFECT", held.reason
    denied = [e for e in held.evidence if e.kind == "observe"][0]
    assert denied.url.endswith("/res/res-0") and denied.status == 404


def test_a_direction_mismatch_is_refused(server):
    result = run_plan(_plan(server, "S2", "into_victim"), _sessions(),
                      _record(server), allow_private=True)
    assert result.verdict == "BLOCKED"
    assert "from_victim" in result.reason
    assert _Store.requests == 0


def test_s1_names_the_product_it_needs(server):
    result = run_plan(_plan(server, "S1", "into_victim"), _sessions(),
                      _record(server), allow_private=True)
    assert result.verdict == "BLOCKED"
    assert "needs a product plan" in result.reason
    assert "trigger" in result.reason and "effect" in result.reason
    assert _Store.requests == 0


def test_a_captured_placeholder_without_a_path_is_a_plan_error(server):
    with pytest.raises(ValueError, match="capture path"):
        Plan(plant=Step(f"{server}/res", "POST", "{}", "application/json"),
             observe=Step(f"{server}/res/{{captured}}"),
             credit=Step(f"{server}/res"), base_url=server, class_key="A4")


def test_a_missing_capture_in_the_response_is_inconclusive(server):
    _Store.return_name = False
    result = run_plan(_plan(server, "A4", baseline=True), _sessions(),
                      _record(server), allow_private=True)
    assert result.verdict == "INCONCLUSIVE"
    assert "carried no 'name'" in result.reason


def test_the_gemini_file_plan_is_multipart_and_captures():
    plan = gemini.plan("files", "S2")
    assert plan.direction == "from_victim" and plan.capture == "file.name"
    assert "multipart/related" in plan.plant.content_type
    assert "{marker}" in plan.plant.body
    assert plan.observe.url.endswith("/v1beta/files?pageSize=100")


def test_the_gemini_a4_plan_addresses_the_captured_resource():
    plan = gemini.plan("files", "A4")
    assert plan.observe.url.endswith("/v1beta/{captured}")
    assert plan.capture == "file.name"
    assert plan.baseline is not None and plan.baseline.url.endswith("/v1beta/files?pageSize=100")


def test_the_gemini_free_tier_limits_are_named():
    with pytest.raises(ValueError, match="free tier"):
        gemini.plan("cached", "S2")
    with pytest.raises(ValueError, match="long-running"):
        gemini.plan("batches", "S2")
    with pytest.raises(ValueError, match="501"):
        gemini.plan("tuned", "S2")
    with pytest.raises(ValueError, match="surface"):
        gemini.plan("nope", "S2")
