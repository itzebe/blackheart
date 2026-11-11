"""Tests for the provider-independent LLM layer (mission Parts 2, 3, 8, 9)."""

from __future__ import annotations

import json

import pytest

from blackheart.llm import (
    ChatMessage,
    DataClassification,
    ErrorCategory,
    LLMClient,
    LLMError,
    LLMRequest,
    ModelRouter,
    PROVIDERS,
    get_provider,
    load_config,
    validate_config,
)
from blackheart.llm.accounting import Budget, UsageLedger
from blackheart.llm.adapter import ProviderAdapter
from blackheart.llm.models import classify_http_status
from blackheart.llm.routing import DangerGuard
from blackheart.llm.transport import HttpResponse, MockTransport


# --------------------------------------------------------------------------- #
# Catalogue
# --------------------------------------------------------------------------- #

def test_catalogue_has_the_candidate_providers():
    names = {p.name for p in PROVIDERS}
    for expected in ("openrouter", "groq", "gemini", "nvidia", "sambanova", "zai",
                     "cloudflare", "mistral", "cohere", "llm7", "cerebras", "kilo",
                     "together", "local"):
        assert expected in names


def test_every_provider_states_its_free_tier_honestly():
    for p in PROVIDERS:
        assert p.free_tier, f"{p.name} has no free-tier note"
        # No provider may claim an unlimited quota.
        assert "unlimited" not in p.free_tier.lower() or "not unlimited" in p.free_tier.lower()


def test_non_free_providers_are_flagged():
    # Together and Kilo are not verified free; the catalogue must say so.
    assert get_provider("together").free is False
    assert get_provider("kilo").free is False


# --------------------------------------------------------------------------- #
# Error classification
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("status,body,expected", [
    (401, "unauthorized", ErrorCategory.AUTH),
    (403, "quota exceeded", ErrorCategory.RATE_LIMIT),
    (429, "slow down", ErrorCategory.RATE_LIMIT),
    (402, "payment required", ErrorCategory.PAYMENT_REQUIRED),
    (504, "gateway timeout", ErrorCategory.TIMEOUT),
    (400, "context length exceeded", ErrorCategory.CONTEXT_LENGTH),
    (500, "internal error", ErrorCategory.UNAVAILABLE),
])
def test_classify_http_status(status, body, expected):
    assert classify_http_status(status, body) == expected


def test_retryable_categories():
    assert ErrorCategory.RATE_LIMIT.retryable
    assert ErrorCategory.TIMEOUT.retryable
    assert ErrorCategory.UNAVAILABLE.retryable
    assert not ErrorCategory.AUTH.retryable
    assert not ErrorCategory.BAD_REQUEST.retryable
    assert not ErrorCategory.PRIVACY_BLOCKED.retryable


# --------------------------------------------------------------------------- #
# Adapter (mock transport)
# --------------------------------------------------------------------------- #

def _ok_handler(method, url, headers, body):
    if url.endswith("/models"):
        return {"data": [{"id": "m1"}, {"id": "m2"}]}
    return {"choices": [{"message": {"content": "hello", "tool_calls": []},
                         "finish_reason": "stop"}],
            "model": "m1", "usage": {"prompt_tokens": 3, "completion_tokens": 2,
                                     "total_tokens": 5}}


def test_adapter_parses_a_completion():
    spec = get_provider("groq")
    adapter = ProviderAdapter(spec, api_key="k", transport=MockTransport(_ok_handler))
    resp = adapter.complete(LLMRequest(messages=[ChatMessage.user("hi")], model="m1"))
    assert resp.content == "hello"
    assert resp.usage.total_tokens == 5
    assert resp.provider == "groq"


def test_adapter_lists_models():
    spec = get_provider("groq")
    adapter = ProviderAdapter(spec, api_key="k", transport=MockTransport(_ok_handler))
    assert adapter.list_models() == ["m1", "m2"]


def test_adapter_classifies_http_error():
    spec = get_provider("groq")
    adapter = ProviderAdapter(
        spec, api_key="k",
        transport=MockTransport(lambda *a: HttpResponse(status=429, body="rate limited")))
    with pytest.raises(LLMError) as exc:
        adapter.complete(LLMRequest(messages=[ChatMessage.user("hi")], model="m1"))
    assert exc.value.category == ErrorCategory.RATE_LIMIT


def test_adapter_health_reports_unconfigured():
    spec = get_provider("groq")
    adapter = ProviderAdapter(spec, api_key="", transport=MockTransport(_ok_handler))
    status = adapter.health()
    assert not status.available and not status.configured


def test_json_mode_parses_structured_output():
    def handler(method, url, headers, body):
        return {"choices": [{"message": {"content": '```json\n{"class": "x"}\n```'},
                             "finish_reason": "stop"}], "model": "m", "usage": {}}
    adapter = ProviderAdapter(get_provider("groq"), api_key="k",
                              transport=MockTransport(handler))
    resp = adapter.complete(LLMRequest(messages=[ChatMessage.user("hi")],
                                       model="m", json_mode=True))
    assert resp.parsed == {"class": "x"}


# --------------------------------------------------------------------------- #
# Client: fallback, retry, privacy, budgets, danger guard
# --------------------------------------------------------------------------- #

def _cfg(**env):
    return load_config(environ=env)


def test_client_zero_provider_simulates():
    client = LLMClient(_cfg())
    resp = client.complete(LLMRequest(messages=[ChatMessage.user("hi")]),
                           role="hypothesis-generator")
    assert resp.simulated and resp.provider == "simulated"


def test_client_falls_back_on_rate_limit():
    env = {"OPENROUTER_API_KEY": "sk-or-v1-aaaa", "GROQ_API_KEY": "gsk_bbbb"}
    transport = MockTransport(lambda method, url, headers, body: (
        HttpResponse(status=429, body="rl") if "openrouter" in url else
        {"choices": [{"message": {"content": "groq-ok"}, "finish_reason": "stop"}],
         "model": "m", "usage": {"total_tokens": 2}}))
    client = LLMClient(_cfg(**env), transport=transport, allow_simulation=False)
    resp = client.complete(LLMRequest(messages=[ChatMessage.user("hi")]),
                           order=["openrouter", "groq"])
    assert resp.provider == "groq" and not resp.simulated


def test_client_does_not_loop_forever_on_repeated_failure():
    env = {"OPENROUTER_API_KEY": "sk-or-v1-aaaa"}
    transport = MockTransport(lambda *a: HttpResponse(status=429, body="rl"))
    client = LLMClient(_cfg(**env), transport=transport)
    # Falls back to simulation rather than looping.
    resp = client.complete(LLMRequest(messages=[ChatMessage.user("hi")]))
    assert resp.simulated


def test_client_non_retryable_error_raises():
    env = {"GROQ_API_KEY": "gsk_bbbb"}
    transport = MockTransport(lambda *a: HttpResponse(status=400, body="bad request"))
    client = LLMClient(_cfg(**env), transport=transport, allow_simulation=False)
    with pytest.raises(LLMError) as exc:
        client.complete(LLMRequest(messages=[ChatMessage.user("hi")]),
                        order=["groq"])
    assert exc.value.category == ErrorCategory.BAD_REQUEST


def test_client_refuses_private_payload_to_external_provider():
    env = {"GROQ_API_KEY": "gsk_bbbb"}
    transport = MockTransport(_ok_handler)
    client = LLMClient(_cfg(**env), transport=transport, allow_simulation=True)
    # PRIVATE exceeds the default 'internal' ceiling -> not sent, falls to simulation.
    resp = client.complete(
        LLMRequest(messages=[ChatMessage.user("secret")],
                   classification=DataClassification.PRIVATE),
        order=["groq"])
    assert resp.simulated
    # The provider was never contacted.
    assert not any("api.groq.com" in c["url"] for c in transport.calls)


def test_client_local_only_blocks_external():
    env = {"GROQ_API_KEY": "gsk_bbbb", "BLACKHEART_LLM_LOCAL_ONLY": "true"}
    transport = MockTransport(_ok_handler)
    client = LLMClient(_cfg(**env), transport=transport)
    resp = client.complete(LLMRequest(messages=[ChatMessage.user("hi")]))
    assert resp.simulated
    assert not any("api.groq.com" in c["url"] for c in transport.calls)


def test_budget_guard_stops_requests():
    env = {"GROQ_API_KEY": "gsk_bbbb"}
    budgets = {"groq": Budget(max_requests=0)}
    client = LLMClient(_cfg(**env), transport=MockTransport(_ok_handler),
                       budgets=budgets)
    resp = client.complete(LLMRequest(messages=[ChatMessage.user("hi")]),
                           order=["groq"])
    assert resp.simulated  # budget exhausted -> no call, fall back


def test_usage_ledger_records_and_summarises(tmp_path):
    env = {"GROQ_API_KEY": "gsk_bbbb"}
    ledger = UsageLedger(tmp_path / "usage.jsonl")
    client = LLMClient(_cfg(**env), transport=MockTransport(_ok_handler), ledger=ledger)
    client.complete(LLMRequest(messages=[ChatMessage.user("hi")]), order=["groq"],
                    role="x")
    summary = ledger.summary()
    assert summary["total_requests"] == 1
    assert summary["providers"]["groq"]["total_tokens"] == 5


def test_danger_guard_executes_once():
    guard = DangerGuard()
    calls = []
    r1, dup1 = guard.execute_once("k", lambda: calls.append(1) or "result")
    r2, dup2 = guard.execute_once("k", lambda: calls.append(2) or "other")
    assert r1 == "result" and not dup1
    assert r2 == "result" and dup2
    assert calls == [1]  # the side effect happened exactly once


# --------------------------------------------------------------------------- #
# Routing
# --------------------------------------------------------------------------- #

def test_router_simulates_when_no_provider():
    router = ModelRouter(_cfg())
    d = router.route("hypothesis-generator")
    assert d.simulated and d.provider == "simulated"


def test_router_uses_measured_performance():
    env = {"GROQ_API_KEY": "gsk_b", "GEMINI_API_KEY": "g"}
    measured = {
        "groq/openai/gpt-oss-120b": {"role:hypothesis-generator": 0.95},
        "gemini/gemini-2.0-flash": {"role:hypothesis-generator": 0.2},
    }
    router = ModelRouter(_cfg(**env), benchmarks=measured)
    d = router.route("hypothesis-generator")
    assert d.provider == "groq" and d.measured


def test_router_respects_privacy_ceiling():
    env = {"GROQ_API_KEY": "gsk_b"}
    router = ModelRouter(_cfg(**env))
    d = router.route("hypothesis-generator", classification=DataClassification.PRIVATE)
    # Groq's default ceiling is 'internal'; a PRIVATE payload cannot be routed there.
    assert d.simulated


def test_router_explain_lists_candidates():
    env = {"GROQ_API_KEY": "gsk_b"}
    router = ModelRouter(_cfg(**env))
    explain = router.explain("hypothesis-generator")
    assert explain["chosen"] is not None
    assert explain["requirement"]["min_context"] > 0


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #

def test_config_unknown_mode_falls_back_safely():
    cfg = load_config(environ={"BLACKHEART_LLM_MODE": "nonsense"})
    assert cfg.mode == "local"


def test_config_validation_warns_without_leaking():
    cfg = load_config(environ={"BLACKHEART_LLM_MODE": "multi"})
    warnings = validate_config(cfg)
    assert any("zero-provider" in w for w in warnings)
    # The summary never contains a key value.
    summary = cfg.redacted_summary()
    assert "configured_count" in summary
    assert "OPENROUTER_API_KEY" in json.dumps(summary)  # the *name*, not a value


def test_config_model_override_is_honoured():
    env = {"GROQ_API_KEY": "g", "BLACKHEART_GROQ_MODELS": "a/b, c/d"}
    cfg = load_config(environ=env)
    assert cfg.models_for(get_provider("groq")) == ["a/b", "c/d"]


def test_config_default_ceiling_is_honoured():
    cfg = load_config(environ={"BLACKHEART_LLM_DEFAULT_CEILING": "private"})
    assert cfg.ceiling_for(get_provider("groq")) == "private"


def test_env_budget_is_applied():
    env = {"GROQ_API_KEY": "g", "BLACKHEART_MAX_REQUESTS_PER_PROVIDER": "3"}
    client = LLMClient(load_config(environ=env))
    assert client.budgets.budget_for("groq").max_requests == 3
