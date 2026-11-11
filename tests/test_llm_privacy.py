"""Privacy and secret-leakage tests for the LLM layer (mission Part 9)."""

from __future__ import annotations

import json

import pytest

from blackheart.llm import (
    ChatMessage,
    DataClassification,
    LLMClient,
    LLMRequest,
    load_config,
    redact,
    looks_like_secret,
    assert_no_secrets,
)
from blackheart.llm.accounting import AuditLog
from blackheart.llm.redaction import SecretLeakError
from blackheart.llm.transport import MockTransport


# --------------------------------------------------------------------------- #
# Redaction
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("secret", [
    "sk-or-v1-abcdefghijklmnopqrstuvwx",
    "gsk_abcdefghijklmnopqrstuvwxyz",
    "AIzaSyA1234567890abcdefghijklmnopqrst",
    "sk-ant-abcdefghijklmnopqrstuvwxyz",
    "ghp_abcdefghijklmnopqrstuvwxyz0123",
    "Bearer abcdefghijklmnopqrstuvwxyz",
    "AKIAIOSFODNN7EXAMPLE",
])
def test_redact_removes_known_secret_shapes(secret):
    text = f"the credential is {secret} ok"
    cleaned = redact(text)
    assert secret not in cleaned
    assert "REDACTED" in cleaned


def test_redact_removes_pem_private_key():
    pem = ("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n-----END PRIVATE KEY-----")
    cleaned = redact(f"key:\n{pem}\nend")
    assert "PRIVATE KEY" not in cleaned
    assert "REDACTED:private-key" in cleaned


def test_redact_removes_registered_env_value():
    env = {"GROQ_API_KEY": "totally-unusual-credential-shape-123"}
    cleaned = redact("token: totally-unusual-credential-shape-123", environ=env)
    assert "totally-unusual-credential-shape-123" not in cleaned


def test_looks_like_secret_detects_env_value():
    env = {"MISTRAL_API_KEY": "zzz-super-secret-value-98765"}
    assert looks_like_secret("value=zzz-super-secret-value-98765", environ=env)


def test_assert_no_secrets_raises():
    with pytest.raises(SecretLeakError):
        assert_no_secrets("leaked gsk_abcdefghijklmnopqrstuvwxyz", environ={})


# --------------------------------------------------------------------------- #
# Client-level privacy gate
# --------------------------------------------------------------------------- #

def _ok_handler(method, url, headers, body):
    return {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
            "model": "m", "usage": {"total_tokens": 1}}


def test_private_payload_never_leaves_for_external_provider():
    env = {"GROQ_API_KEY": "gsk_bbbbbbbbbbbbbbbbbbbb"}
    transport = MockTransport(_ok_handler)
    client = LLMClient(load_config(environ=env), transport=transport)
    client.complete(LLMRequest(messages=[ChatMessage.user("target evidence")],
                               classification=DataClassification.PRIVATE),
                    order=["groq"])
    assert not any("api.groq.com" in c["url"] for c in transport.calls)


def test_public_payload_is_allowed_through():
    env = {"GROQ_API_KEY": "gsk_bbbbbbbbbbbbbbbbbbbb"}
    transport = MockTransport(_ok_handler)
    client = LLMClient(load_config(environ=env), transport=transport,
                       allow_simulation=False)
    resp = client.complete(LLMRequest(messages=[ChatMessage.user("public docs")],
                                      classification=DataClassification.PUBLIC),
                           order=["groq"])
    assert resp.provider == "groq"


def test_audit_log_records_blocked_request_without_secret(tmp_path):
    env = {"GROQ_API_KEY": "gsk_bbbbbbbbbbbbbbbbbbbb"}
    audit = AuditLog(tmp_path / "audit.jsonl")
    client = LLMClient(load_config(environ=env), transport=MockTransport(_ok_handler),
                       audit=audit)
    client.complete(LLMRequest(messages=[ChatMessage.user("private data")],
                               classification=DataClassification.PRIVATE),
                    order=["groq"], role="x")
    events = audit.events()
    assert events and events[0]["sent"] is False
    assert "private" in events[0]["classification"]
    # The audit never stores a credential.
    assert "gsk_bbbb" not in json.dumps(events)


def test_outgoing_prompt_with_embedded_secret_is_blocked():
    env = {"GROQ_API_KEY": "gsk_bbbbbbbbbbbbbbbbbbbb"}
    transport = MockTransport(_ok_handler)
    client = LLMClient(load_config(environ=env), transport=transport,
                       allow_simulation=False)
    # The prompt contains a *different* provider's key; redaction should scrub it,
    # so the call proceeds -- but the transmitted body must not contain the secret.
    secret = "sk-ant-abcdefghijklmnopqrstuvwxyz"
    client.complete(LLMRequest(messages=[ChatMessage.user(f"here: {secret}")],
                               classification=DataClassification.PUBLIC),
                    order=["groq"])
    sent = json.dumps(transport.calls[-1]["body"])
    assert secret not in sent


def test_client_does_not_mutate_caller_request():
    env = {}
    client = LLMClient(load_config(environ=env))
    req = LLMRequest(messages=[ChatMessage.user("gsk_abcdefghijklmnopqrstuvwxyz")])
    client.complete(req)
    # The original message is untouched; only the copy sent was redacted.
    assert "gsk_" in req.messages[0].content
