"""Gate A harness tests (mission: real-provider verification + safety).

These tests exercise the *machinery* of Gate A with controlled transports. Every
result is labelled MOCKED or SIMULATED -- none of these tests contacts a real
provider, and none may be reported as a live result. The live path is covered
structurally (it is only taken when both credentials exist).
"""

from __future__ import annotations

import json

import pytest

from blackheart.llm import gate_a
from blackheart.llm.models import ErrorCategory, LLMError
from blackheart.llm.transport import HttpResponse, MockTransport

_OK = lambda *a: {"choices": [{"message": {"content": "OK"}, "finish_reason": "stop"}],
                  "model": "m", "usage": {"total_tokens": 3}}


# --------------------------------------------------------------------------- #
# Credential presence
# --------------------------------------------------------------------------- #

def test_credential_status_reports_booleans_only():
    status = gate_a.credential_status(environ={"GEMINI_API_KEY": "AIza-secret",
                                               "GROQ_API_KEY": ""})
    assert status == {"gemini": True, "groq": False}
    assert all(isinstance(v, bool) for v in status.values())


def test_credential_status_absent():
    assert gate_a.credential_status(environ={}) == {"gemini": False, "groq": False}


# --------------------------------------------------------------------------- #
# Failure classification battery
# --------------------------------------------------------------------------- #

def test_failure_battery_all_pass():
    checks = gate_a.failure_battery("groq")
    assert [c.name for c in checks] == [f"failure:{s}" for s in gate_a.FAILURE_SCENARIOS]
    assert all(c.ok for c in checks), [c.to_dict() for c in checks if not c.ok]
    assert all(c.evidence == "MOCKED" for c in checks)


def test_retry_is_bounded_counts_attempts():
    check = gate_a.retry_is_bounded("groq", max_retries=2)
    assert check.ok
    assert "attempts=3" in check.detail


# --------------------------------------------------------------------------- #
# Cross-provider fallback
# --------------------------------------------------------------------------- #

def test_fallback_battery_all_pass():
    checks = gate_a.fallback_battery()
    assert all(c.ok for c in checks), [c.to_dict() for c in checks if not c.ok]
    names = {c.name for c in checks}
    assert "fallback:no-repeat-no-loop" in names
    assert "fallback:both-fail-fails-closed" in names


# --------------------------------------------------------------------------- #
# Secret egress
# --------------------------------------------------------------------------- #

def test_secret_egress_all_pass(tmp_path):
    checks = gate_a.secret_egress_checks(workdir=str(tmp_path / "gate-a"))
    assert all(c.ok for c in checks), [c.to_dict() for c in checks if not c.ok]
    assert len(checks) == 8


# --------------------------------------------------------------------------- #
# Disagreement machinery
# --------------------------------------------------------------------------- #

def test_disagreement_preserves_both_conclusions():
    d = gate_a.run_disagreement(live=False)
    assert d["evidence"] == "SIMULATED"
    assert d["tasks"] == len(gate_a.DISAGREEMENT_TASKS) == 12
    # The fixed subset must disagree; the rest must agree.
    disagree = {r["task"] for r in d["records"] if r["needs_evidence"]}
    agree = {r["task"] for r in d["records"] if r["agree"]}
    assert disagree == {"T01", "T04", "T07", "T11"}
    assert len(agree) == 8
    assert d["disagreements"] == 4
    # Both providers' verdicts are retained verbatim for a disagreeing task.
    rec = next(r for r in d["records"] if r["task"] == "T01")
    assert rec["answers"]["gemini"]["verdict"] != rec["answers"]["groq"]["verdict"]
    assert "NOT averaged" in d["note"]


# --------------------------------------------------------------------------- #
# Live probe structure (mocked transport => MOCKED label)
# --------------------------------------------------------------------------- #

def test_live_probe_mocked_is_labelled_mocked():
    check = gate_a.live_probe("groq", environ={"GROQ_API_KEY": "gsk_" + "a" * 30},
                              transport=MockTransport(_OK))
    assert check.ok and check.evidence == "MOCKED"
    assert "model=m" in check.detail


def test_live_probe_missing_key_sends_nothing():
    transport = MockTransport(_OK)
    check = gate_a.live_probe("groq", environ={}, transport=transport)
    assert not check.ok
    assert "absent" in check.detail
    assert transport.calls == []  # no request is attempted without a key


def test_live_probe_never_accepts_a_simulation():
    # If the client would return a simulation, the probe must fail, not pass.
    check = gate_a.live_probe("groq", environ={"GROQ_API_KEY": "gsk_" + "a" * 30},
                              transport=MockTransport(lambda *a: HttpResponse(429, "rl")))
    assert not check.ok


# --------------------------------------------------------------------------- #
# Adapter robustness (unexpected provider responses)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("body,expected", [
    ("[1, 2, 3]", ErrorCategory.BAD_REQUEST),   # non-object JSON
    ("123", ErrorCategory.BAD_REQUEST),          # scalar JSON
    ('{"choices": []}', ErrorCategory.BAD_REQUEST),
    ('{"choices": [{"finish_reason": "stop"}]}', ErrorCategory.BAD_REQUEST),
    ('{"choices": [{"message": {"content": ""}, "finish_reason": "stop"}]}',
     ErrorCategory.BAD_REQUEST),
])
def test_adapter_rejects_unusable_bodies(body, expected):
    from blackheart.llm import ChatMessage, LLMClient, LLMRequest, load_config

    client = LLMClient(load_config(environ={"GROQ_API_KEY": "gsk_" + "a" * 30}),
                       transport=MockTransport(lambda *a: HttpResponse(200, body)),
                       allow_simulation=False)
    with pytest.raises(LLMError) as exc:
        client.complete(LLMRequest(messages=[ChatMessage.user("hi")], model="m"),
                        provider="groq")
    assert exc.value.category == expected


def test_adapter_accepts_tool_call_only_response():
    from blackheart.llm import ChatMessage, LLMClient, LLMRequest, load_config

    body = {"choices": [{"message": {"content": "", "tool_calls": [
        {"id": "1", "type": "function",
         "function": {"name": "t", "arguments": "{}"}}]}, "finish_reason": "tool_calls"}]}
    client = LLMClient(load_config(environ={"GROQ_API_KEY": "gsk_" + "a" * 30}),
                       transport=MockTransport(lambda *a: body), allow_simulation=False)
    resp = client.complete(LLMRequest(messages=[ChatMessage.user("hi")], model="m"),
                           provider="groq")
    assert resp.tool_calls and resp.content == ""


# --------------------------------------------------------------------------- #
# Whole-report behaviour
# --------------------------------------------------------------------------- #

def test_run_gate_a_partial_without_credentials(tmp_path):
    report = gate_a.run_gate_a(environ={}, workdir=str(tmp_path / "gate-a"))
    assert report.status() == "GATE A - PARTIAL"
    assert report.credentials == {"gemini": False, "groq": False}
    assert report.live == []  # no live probe without credentials
    assert all(c.ok for c in report.all_checks())


def test_gate_a_report_never_contains_a_credential(tmp_path):
    canary = "gsk_" + "CANARY" + "0" * 20
    report = gate_a.run_gate_a(environ={"GROQ_API_KEY": canary, "GEMINI_API_KEY": ""},
                               workdir=str(tmp_path / "gate-a"), live=False)
    blob = json.dumps(report.to_dict())
    assert canary not in blob
