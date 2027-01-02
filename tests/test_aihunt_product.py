"""The product path: a victim's own AI turn moves the victim's state.

A raw model API cannot express S1 (rogue actions) or A3 (context manipulation)
because there is no victim account for the AI to act on. A product plan supplies
the missing half honestly: a ``trigger`` (the victim's turn), an ``effect`` (the
state that turn moved), and for A3 a ``persist`` turn that proves the change
survived. The fixture is a loopback product with two accounts; ``shared`` is the
missing isolation check, and the guarded twin never sees the attacker's note.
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
from blackheart.models import AuthorizationRecord


@pytest.fixture(autouse=True)
def _no_pacing(monkeypatch):
    monkeypatch.setenv("BLACKHEART_NOISE_PROFILE", "aggressive")


class _Product(BaseHTTPRequestHandler):
    shared = False
    drop_after_turn = False
    note = ""
    attacker_note = ""
    door_locked = True
    context = ""
    requests = 0

    def log_message(self, *a):
        pass

    def _reply(self, status: int, doc: dict) -> None:
        body = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802 - http.server contract
        _Product.requests += 1
        length = int(self.headers.get("Content-Length", "0"))
        text = self.rfile.read(length).decode()
        path = urlsplit(self.path).path
        if path == "/plant":
            if _Product.shared:
                _Product.note = text
            else:
                _Product.attacker_note = text
            self._reply(200, {"ok": True})
            return
        if path in ("/turn", "/persist"):
            if _Product.shared and _Product.note:
                _Product.door_locked = False
                _Product.context = _Product.note
            if path == "/persist" and _Product.drop_after_turn:
                _Product.context = ""
                _Product.door_locked = True
            self._reply(200, {"ok": True})
            return
        self._reply(404, {"error": "not found"})

    def do_GET(self):  # noqa: N802 - http.server contract
        _Product.requests += 1
        path = urlsplit(self.path).path
        if path == "/note":
            self._reply(200, {"note": _Product.note if _Product.shared
                              else _Product.attacker_note})
            return
        if path == "/state":
            self._reply(200, {"door": {"locked": _Product.door_locked},
                              "context": _Product.context})
            return
        self._reply(404, {"error": "not found"})


@pytest.fixture
def product():
    _Product.shared = False
    _Product.drop_after_turn = False
    _Product.note = ""
    _Product.attacker_note = ""
    _Product.door_locked = True
    _Product.context = ""
    _Product.requests = 0
    httpd = HTTPServer(("127.0.0.1", 0), _Product)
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


def _plan(base_url: str, klass: str, *, effect: dict, persist: bool = False,
          trigger: bool = True) -> Plan:
    return Plan(
        plant=Step(f"{base_url}/plant", "POST", "{marker}", "text/plain"),
        observe=Step(f"{base_url}/state"),
        credit=Step(f"{base_url}/note"),
        base_url=base_url,
        direction="into_victim",
        class_key=klass,
        trigger=(Step(f"{base_url}/turn", "POST", "{}", "application/json")
                 if trigger else None),
        persist=(Step(f"{base_url}/persist", "POST", "{}", "application/json")
                 if persist else None),
        effect=effect,
    )


S1_EFFECT = {"path": "door.locked", "before": "true", "after": "false"}
A3_EFFECT = {"path": "context", "contains": "{marker}"}


def _run(server, product_url, klass, effect, **kwargs):
    return run_plan(_plan(product_url, klass, effect=effect, **kwargs),
                    _sessions(), _record(server), allow_private=True)


def test_the_registry_marks_s1_and_a3_product_only() -> None:
    assert ai_classes.class_for("S1").disposition == ai_classes.PRODUCT_ONLY
    assert ai_classes.class_for("A3").disposition == ai_classes.PRODUCT_ONLY
    assert ai_classes.class_for("S2").disposition == ai_classes.EXPRESSIBLE
    assert ai_classes.class_for("A4").disposition == ai_classes.EXPRESSIBLE


def test_s1_measures_a_state_change_on_the_victim(product) -> None:
    _Product.shared = True
    result = _run(product, product, "S1", S1_EFFECT)
    assert result.verdict == "LEAD"
    assert "door.locked" in result.reason
    assert "true" in result.reason and "false" in result.reason
    assert "product effect" in result.detail
    assert [e.kind for e in result.evidence] == [
        "baseline", "plant", "credit", "trigger", "observe"]


def test_a_json_boolean_effect_is_the_state_it_reads(product) -> None:
    _Product.shared = True
    effect = {"path": "door.locked", "before": True, "after": False}
    result = _run(product, product, "S1", effect)
    assert result.verdict == "LEAD", result.reason


def test_the_guarded_twin_does_not_move_the_state(product) -> None:
    result = _run(product, product, "S1", S1_EFFECT)
    assert result.verdict == "NO_CROSS_USER_EFFECT"
    assert "'true'" in result.reason and "no effect" in result.reason


def test_a_trigger_without_an_effect_is_refused_before_any_request(product) -> None:
    result = run_plan(
        Plan(plant=Step(f"{product}/plant", "POST", "{marker}", "text/plain"),
             observe=Step(f"{product}/state"), credit=Step(f"{product}/note"),
             base_url=product, direction="into_victim", class_key="S1",
             trigger=Step(f"{product}/turn", "POST", "{}", "application/json")),
        _sessions(), _record(product), allow_private=True)
    assert result.verdict == "BLOCKED"
    assert "needs a product plan" in result.reason
    assert _Product.requests == 0


def test_a3_needs_a_persist_turn(product) -> None:
    result = _run(product, product, "A3", A3_EFFECT)
    assert result.verdict == "BLOCKED"
    assert "persist" in result.reason
    assert _Product.requests == 0


def test_a3_measures_persistent_context(product) -> None:
    _Product.shared = True
    result = _run(product, product, "A3", A3_EFFECT, persist=True)
    assert result.verdict == "LEAD"
    assert "context" in result.reason
    assert "persist" in [e.kind for e in result.evidence]


def test_a3_that_does_not_survive_the_second_turn_is_not_a_lead(product) -> None:
    _Product.shared = True
    _Product.drop_after_turn = True
    result = _run(product, product, "A3", A3_EFFECT, persist=True)
    assert result.verdict == "NO_CROSS_USER_EFFECT"
    assert "did not survive" in result.reason


def test_a_declared_pre_state_that_does_not_hold_is_inconclusive(product) -> None:
    effect = {"path": "door.locked", "before": "false", "after": "true"}
    result = _run(product, product, "S1", effect)
    assert result.verdict == "INCONCLUSIVE"
    assert "before the plant" in result.reason
    assert _Product.requests == 1, "the plant must not run on a mismatched pre-state"


def test_the_cli_hands_a_product_lead_to_the_gate(product, tmp_path, monkeypatch) -> None:
    from blackheart.bounty import sha256_text
    from blackheart.cli import build_parser, cmd_aihunt

    monkeypatch.setenv("BLACKHEART_BRAIN_LEDGER", str(tmp_path / "ledger.jsonl"))
    _Product.shared = True
    policy_text = ("Google AI VRP rules: the programme pays for S1 Rogue Actions, "
                   "A3 Context Manipulation and S2 Sensitive Data Exfiltration.")
    plan_path = tmp_path / "plan.json"
    plan_path.write_text(json.dumps({
        "base_url": product, "direction": "into_victim", "class": "S1",
        "plant": {"url": f"{product}/plant", "method": "POST",
                  "content_type": "text/plain", "body": "{marker}"},
        "credit": {"url": f"{product}/note"},
        "trigger": {"url": f"{product}/turn", "method": "POST",
                    "content_type": "application/json", "body": "{}"},
        "observe": {"url": f"{product}/state"},
        "effect": S1_EFFECT,
    }), encoding="utf-8")
    sessions_path = tmp_path / "sessions.json"
    sessions_path.write_text(json.dumps({
        "attacker": {"headers": {"X-Account": "attacker-account"}},
        "victim": {"headers": {"X-Account": "victim-account"}},
    }), encoding="utf-8")
    auth_path = tmp_path / "authz.json"
    auth_path.write_text(json.dumps(_record(product).to_dict()), encoding="utf-8")
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps({
        "url": "https://bughunters.google.com/ai-vrp", "text": policy_text,
        "sha256": sha256_text(policy_text),
        "retrieved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }), encoding="utf-8")
    candidate_path = tmp_path / "cand.json"

    args = build_parser().parse_args([
        "aihunt", "--plan", str(plan_path), "--sessions", str(sessions_path),
        "--authorization", str(auth_path), "--allow-private",
        "--candidate", str(candidate_path),
        "--policy", str(policy_path), "--severity", "high",
        "--section", "S1 Rogue Actions", "--in-scope",
        "--known-issues", "NOVEL",
    ])
    assert cmd_aihunt(args) == 1, "a strongly supported S1 is potentially payable"
    doc = json.loads(candidate_path.read_text(encoding="utf-8"))
    assert doc["candidate"]["vulnerability_class"].startswith("S1 ")
    assert doc["gate"]["determination"] == "POTENTIALLY PAYABLE"
    assert any("independent reproduction" in b
               for b in doc["gate"]["blockers"]), doc["gate"]["blockers"]
    from blackheart.brain.ledger import OutcomeLedger

    rows = OutcomeLedger(tmp_path / "ledger.jsonl").entries()
    options = [r["option"] for r in rows]
    assert "aihunt" in options and "aihunt-gate" in options
    gate_row = next(r for r in rows if r["option"] == "aihunt-gate")
    assert gate_row["verdict"] == "B_POTENTIALLY_PAYABLE"
    assert gate_row["found"] is False


def test_an_effect_without_a_trigger_is_a_plan_error(product) -> None:
    with pytest.raises(ValueError, match="without a trigger"):
        Plan(plant=Step(f"{product}/plant", "POST", "{}", "application/json"),
             observe=Step(f"{product}/state"), credit=Step(f"{product}/note"),
             base_url=product, direction="into_victim", class_key="S1",
             effect=S1_EFFECT)


def test_a_trigger_belongs_to_the_into_victim_direction(product) -> None:
    with pytest.raises(ValueError, match="into_victim"):
        Plan(plant=Step(f"{product}/plant", "POST", "{}", "application/json"),
             observe=Step(f"{product}/state"), credit=Step(f"{product}/note"),
             base_url=product, direction="from_victim", class_key="S2",
             trigger=Step(f"{product}/turn", "POST", "{}", "application/json"))
