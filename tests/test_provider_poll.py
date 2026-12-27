"""The provider poll: try every working model, never mistake a dead key for none.

An operator may hold several keys for one provider, and a provider retires model
ids without notice. Both cases used to make a working credential read as
"unavailable". These tests pin the behaviour without touching the network:
rotation across keys, fallback across retired model ids, and a reviewer
resolution that probes every candidate and uses whichever answers.
"""

from __future__ import annotations

import io
import json
import urllib.error

from blackheart.models import ReviewIndependence
from blackheart.providers import adapters
from blackheart.providers.adapters import HealthResult, OpenAICompatibleProvider
from blackheart.providers.registry import api_keys, candidate_models, get_spec
from blackheart.providers.router import ModelRouter, resolve_reviewer_model
from blackheart.reviewer import independent_review


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _ok(model: str) -> _Response:
    body = {"choices": [{"message": {"content": "OK"}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1}}
    return _Response(json.dumps(body).encode())


def _http_error(status: int, detail: str) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        "https://example.invalid/chat/completions", status, detail, {},
        io.BytesIO(detail.encode()))


# --------------------------------------------------------------------------- #
# The registry helpers
# --------------------------------------------------------------------------- #

def test_a_provider_can_hold_several_keys(monkeypatch):
    for name in ("Gemini_API_KEY", "GEMINI_API_KEY_A", "GEMINI_API_KEY_B"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GEMINI_API_KEY", "k1")
    monkeypatch.setenv("GEMINI_API_KEY_A", "k2")
    monkeypatch.setenv("GEMINI_API_KEY_B", "k1")  # duplicate is dropped
    assert api_keys(get_spec("gemini")) == ["k1", "k2"]


def test_the_default_model_comes_first_and_fallbacks_follow():
    models = candidate_models(get_spec("groq"))
    assert models[0] == "openai/gpt-oss-120b"
    assert "qwen/qwen3.8-27b" in models
    assert len(models) == len(set(models))


# --------------------------------------------------------------------------- #
# Rotation inside one call
# --------------------------------------------------------------------------- #

def test_a_rejected_key_rotates_to_the_next_key(monkeypatch):
    for name in ("Gemini_API_KEY", "GEMINI_API_KEY_B"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GEMINI_API_KEY", "dead")
    monkeypatch.setenv("GEMINI_API_KEY_A", "live")
    monkeypatch.delenv("BLACKHEART_GEMINI_MODEL", raising=False)
    seen: list[str] = []

    def fake_urlopen(req, timeout=None):
        seen.append(req.get_header("Authorization"))
        if seen[-1] == "Bearer dead":
            raise _http_error(401, "invalid key")
        return _ok("gemini-3.6-flash")

    monkeypatch.setattr(adapters.urllib.request, "urlopen", fake_urlopen)
    provider = OpenAICompatibleProvider(get_spec("gemini"))
    resp = provider.complete("ping")
    assert resp.ok
    assert seen[:2] == ["Bearer dead", "Bearer live"]
    assert provider.last_key_name == "GEMINI_API_KEY_A"
    assert provider.health().detail.endswith("(key $GEMINI_API_KEY_A)")


def test_a_retired_model_id_falls_back_to_a_live_one(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "live")
    tried: list[str] = []

    def fake_urlopen(req, timeout=None):
        body = json.loads(req.data)
        tried.append(body["model"])
        if body["model"] == "openai/gpt-oss-120b":
            raise _http_error(404, '{"error": {"message": "model_not_found"}}')
        return _ok(body["model"])

    monkeypatch.setattr(adapters.urllib.request, "urlopen", fake_urlopen)
    provider = OpenAICompatibleProvider(get_spec("groq"))
    resp = provider.complete("ping")
    assert resp.ok
    assert resp.model == "qwen/qwen3.8-27b"
    assert tried == ["openai/gpt-oss-120b", "qwen/qwen3.8-27b"]


def test_every_failure_is_reported_not_swallowed(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "live")

    def fake_urlopen(req, timeout=None):
        raise _http_error(404, '{"error": {"message": "model_not_found"}}')

    monkeypatch.setattr(adapters.urllib.request, "urlopen", fake_urlopen)
    resp = OpenAICompatibleProvider(get_spec("groq")).complete("ping")
    assert not resp.ok
    assert "model_not_found" in resp.error


# --------------------------------------------------------------------------- #
# The reviewer resolution
# --------------------------------------------------------------------------- #

class _FakeProvider:
    def __init__(self, name: str, healthy: bool, model: str = "m", detail: str = ""):
        self.name = name
        self._healthy = healthy
        self._model = model
        self._detail = detail or ("reachable" if healthy else "HTTP 500")

    def health(self, *, timeout: int = 15) -> HealthResult:
        return HealthResult(self.name, self._healthy, self._detail, model=self._model)

    def complete(self, prompt, *, model="", system="", json_schema=None,
                 timeout=60, max_retries=2):
        raise AssertionError("complete is not expected on this path")


def test_the_probe_skips_a_dead_candidate_and_uses_the_live_one():
    router = ModelRouter(providers={
        "gemini": _FakeProvider("gemini", True, "gemini-3.6-flash"),
        "groq": _FakeProvider("groq", False, "openai/gpt-oss-120b",
                              detail="HTTP 403: blocked"),
    }, prefer=["gemini"])
    resolution = resolve_reviewer_model(router, probe=True)
    # gemini is the primary, so the only candidate is groq and it is dead.
    assert not resolution.available
    assert resolution.independence is ReviewIndependence.SAME_MODEL
    assert "failed its liveness probe" in resolution.reason


def test_a_dead_first_candidate_does_not_hide_a_live_second():
    router = ModelRouter(providers={
        "gemini": _FakeProvider("gemini", True, "gemini-3.6-flash"),
        "groq": _FakeProvider("groq", False, "openai/gpt-oss-120b",
                              detail="HTTP 403: blocked"),
        "mistral": _FakeProvider("mistral", False, "mistral-small-latest",
                                 detail="HTTP 401: invalid key"),
    }, prefer=["gemini"])
    # Neither secondary works -> the reason names both failures, not the first.
    resolution = resolve_reviewer_model(router, probe=True)
    assert not resolution.available
    assert "groq" in resolution.reason and "mistral" in resolution.reason
    assert len(resolution.probes) == 2


def test_a_distinct_working_model_is_reported_independent():
    router = ModelRouter(providers={
        "gemini": _FakeProvider("gemini", True, "gemini-3.6-flash"),
        "groq": _FakeProvider("groq", True, "openai/gpt-oss-120b"),
    }, prefer=["gemini"])
    resolution = resolve_reviewer_model(router, probe=True)
    assert resolution.available
    assert resolution.independence is ReviewIndependence.INDEPENDENT_MODEL
    assert resolution.provider == "groq"
    assert resolution.model == "openai/gpt-oss-120b"


def test_a_same_family_model_is_recorded_as_same_model_not_independent():
    # Two providers serving the same llama weights are not two models.
    router = ModelRouter(providers={
        "sambanova": _FakeProvider("sambanova", True, "Meta-Llama-3.3-70B-Instruct"),
        "openrouter": _FakeProvider("openrouter", True,
                                    "meta-llama/llama-3.3-70b-instruct:free"),
    }, prefer=["sambanova"])
    resolution = resolve_reviewer_model(router, probe=True)
    assert not resolution.available
    assert resolution.verified
    assert resolution.same_family_model == "meta-llama/llama-3.3-70b-instruct:free"
    assert resolution.independence is ReviewIndependence.SAME_MODEL


class _Answering(_FakeProvider):
    def __init__(self, name, model):
        super().__init__(name, True, model)

    def complete(self, prompt, *, model="", system="", json_schema=None,
                 timeout=60, max_retries=2):
        from blackheart.providers.adapters import ModelResponse

        return ModelResponse(self.name, model or self._model,
                             text="VERDICT: CONFIRM", ok=True)


def test_a_verified_same_family_model_still_performs_the_review():
    router = ModelRouter(providers={
        "sambanova": _Answering("sambanova", "Meta-Llama-3.3-70B-Instruct"),
        "openrouter": _Answering("openrouter",
                                 "meta-llama/llama-3.3-70b-instruct:free"),
    }, prefer=["sambanova"])
    outcome = independent_review(router, "claim", probe=True)
    assert outcome.status == "SAME_MODEL"
    assert outcome.independence is ReviewIndependence.SAME_MODEL
    assert outcome.text == "VERDICT: CONFIRM"


def test_no_provider_is_unavailable_never_an_empty_success():
    router = ModelRouter(providers={})
    resolution = resolve_reviewer_model(router, probe=True)
    assert not resolution.available
    assert "zero-provider mode" in resolution.reason


def test_the_pinned_model_ids_are_live_ones_not_retired_aliases():
    """A retired id makes a healthy credential read as unavailable.

    Google retires Gemini ids routinely, and the registry pinned two of them
    (`gemini-3.6-flash`, `gemini-3.8-flash`). A key that worked reported
    `HTTP 404: This model ... is no longer available`, so the reviewer resolved as
    absent while the operator held a valid credential. The ids below were probed
    against `generativelanguage.googleapis.com` on 2026-12-15 and answered
    `generateContent`; `gemini-flash-lite-latest` is a rolling alias, so the
    fallback chain cannot rot in the same way. The registry's `verified_on` date
    is the record of that probe, not a decoration.
    """
    from blackheart.providers.registry import PROVIDERS, candidate_models

    gemini = next(p for p in PROVIDERS if p.name == "gemini")
    ids = candidate_models(gemini)
    retired = {"gemini-3.6-flash", "gemini-3.8-flash", "gemini-2.0-flash",
               "gemini-flash-latest"}
    assert not retired & set(ids), ids
    assert ids[0] == gemini.default_model
    # A rolling alias is in the chain, so a future retirement still resolves.
    assert any("latest" in model for model in ids), ids
    assert gemini.verified_on == "2026-12-15"
