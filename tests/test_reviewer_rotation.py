"""The reviewer must rotate to any provider that works, and say what it tried.

Measured on a host holding several credentials, a healthy Gemini key was reported
dead because a 15-second probe budget was applied to a provider whose first token
takes longer than that, while a faster provider happened to answer. The rotation
existed; the *budget* did not. These tests pin the four behaviours that make
"rotate until one works" true rather than hoped for:

  * a provider's own ``probe_timeout`` is used when the caller names none;
  * a timeout on one model id moves to the next id, not out of the provider;
  * a rejected key moves to the next key of the same provider;
  * a dead candidate never stops a live one, and every attempt is recorded;
  * the baseline the review was measured against is recorded, and whether the
    caller named it.
"""

from __future__ import annotations

import io
import json
import urllib.error


from blackheart.models import ReviewIndependence
from blackheart.providers import adapters
from blackheart.providers.registry import get_spec
from blackheart.providers.router import ModelRouter, resolve_reviewer_model


class _Health:
    def __init__(self, healthy: bool, model: str = "", detail: str = "") -> None:
        self.healthy = healthy
        self.model = model
        self.detail = detail


class _FakeProvider:
    """A provider that records the budget it was probed with and answers as told."""

    def __init__(self, spec, healthy: bool, model: str, seen: list[int]) -> None:
        self.spec = spec
        self._healthy = healthy
        self._model = model
        self._seen = seen

    def health(self, *, timeout: int = 0) -> _Health:
        self._seen.append(timeout)
        return _Health(self._healthy, self._model, "ok" if self._healthy else "dead")


def _router(monkeypatch, providers: dict[str, _FakeProvider]) -> ModelRouter:
    monkeypatch.setenv("BLACKHEART_PROVIDERS", ",".join(providers))
    for name, spec in (
        ("groq", get_spec("groq")),
        ("gemini", get_spec("gemini")),
    ):
        if name in providers:
            monkeypatch.setenv(spec.env_key, "test-key")
    router = ModelRouter.from_env()
    router._providers.update(providers)
    return router


def test_a_provider_probe_uses_its_own_budget_not_a_faster_provider_s(monkeypatch):
    """Gemini's cold first token is not a dead credential."""
    seen: list[int] = []
    spec = get_spec("gemini")
    fake = _FakeProvider(spec, True, spec.default_model, seen)
    router = _router(monkeypatch, {"gemini": fake})
    result = resolve_reviewer_model(router, primary="local", probe=True)
    assert seen and seen[0] == spec.probe_timeout, (
        f"probe used {seen[0]}s, expected the provider's {spec.probe_timeout}s")
    assert result.available and result.independence is ReviewIndependence.INDEPENDENT_MODEL


def test_an_explicit_budget_overrides_the_provider_default(monkeypatch):
    seen: list[int] = []
    spec = get_spec("gemini")
    fake = _FakeProvider(spec, True, spec.default_model, seen)
    router = _router(monkeypatch, {"gemini": fake})
    resolve_reviewer_model(router, primary="local", probe=True, timeout=7)
    assert seen == [7]


def test_a_dead_candidate_does_not_stop_a_live_one_and_every_attempt_is_recorded(monkeypatch):
    seen: list[int] = []
    dead_spec, live_spec = get_spec("gemini"), get_spec("groq")
    dead = _FakeProvider(dead_spec, False, dead_spec.default_model, seen)
    live = _FakeProvider(live_spec, True, live_spec.default_model, seen)
    router = _router(monkeypatch, {"gemini": dead, "groq": live})
    result = resolve_reviewer_model(router, primary="local", probe=True)
    assert result.available and result.provider == "groq"
    assert [p["provider"] for p in result.probes] == ["gemini", "groq"]
    assert result.probes[0]["healthy"] is False and result.probes[1]["healthy"] is True


def test_the_baseline_is_recorded_and_whether_the_caller_named_it(monkeypatch):
    seen: list[int] = []
    spec = get_spec("gemini")
    router = _router(monkeypatch, {"gemini": _FakeProvider(spec, True, spec.default_model, seen)})
    defaulted = resolve_reviewer_model(router, probe=False)
    assert defaulted.primary_defaulted is True
    assert defaulted.primary == router.primary()
    named = resolve_reviewer_model(router, primary="openai/gpt-oss-120b", probe=False)
    assert named.primary_defaulted is False
    assert named.primary == "openai/gpt-oss-120b"


# --------------------------------------------------------------------------- #
# The adapter rotates keys and model ids; a timeout is a model/key problem.
# --------------------------------------------------------------------------- #

class _Resp:
    def __init__(self, payload: dict) -> None:
        self._body = json.dumps(payload).encode()

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _completion(model: str) -> dict:
    return {"choices": [{"message": {"content": "ok"}}], "model": model,
            "usage": {"prompt_tokens": 1, "completion_tokens": 1}}


def test_a_timeout_on_one_model_id_tries_the_next_model_id(monkeypatch):
    """A cold or retired id is a model problem; the provider may still be alive."""
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    provider = adapters.OpenAICompatibleProvider(get_spec("groq"))
    seen: list[str] = []

    def fake_urlopen(req, timeout=None):
        body = json.loads(req.data.decode())
        seen.append(body["model"])
        if len(seen) == 1:
            raise TimeoutError("The read operation timed out")
        return _Resp(_completion(body["model"]))

    monkeypatch.setattr(adapters.urllib.request, "urlopen", fake_urlopen)
    resp = provider.complete("ping", timeout=5, max_retries=0)
    assert resp.ok, resp.error
    assert len(seen) == 2 and seen[0] != seen[1], seen


def test_a_rejected_key_moves_to_the_next_key_of_the_same_provider(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "dead-key")
    monkeypatch.setenv("Gemini_API_KEY", "live-key")
    provider = adapters.OpenAICompatibleProvider(get_spec("gemini"))
    seen: list[str] = []

    def fake_urlopen(req, timeout=None):
        key = req.headers.get("Authorization", "")
        seen.append(key)
        if key.endswith("dead-key"):
            raise urllib.error.HTTPError(req.full_url, 401, "unauthorized", {}, io.BytesIO(b"{}"))
        return _Resp(_completion(get_spec("gemini").default_model))

    monkeypatch.setattr(adapters.urllib.request, "urlopen", fake_urlopen)
    resp = provider.complete("ping", timeout=5, max_retries=0)
    assert resp.ok, resp.error
    assert len(seen) == 2 and seen[0].endswith("dead-key") and seen[1].endswith("live-key")


def test_health_reports_the_key_that_answered(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    provider = adapters.OpenAICompatibleProvider(get_spec("groq"))
    monkeypatch.setattr(
        adapters.urllib.request, "urlopen",
        lambda req, timeout=None: _Resp(_completion(get_spec("groq").default_model)))
    health = provider.health(timeout=5)
    assert health.healthy and "GROQ_API_KEY" in health.detail
