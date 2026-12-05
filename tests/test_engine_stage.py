"""The external-engine stage refuses to run without the gate, and never says clean."""

from __future__ import annotations

import json

import pytest

from blackheart.cli import main
from blackheart.engines import stage
from blackheart.engines.contract import EngineState, Health


class _Meta:
    def to_dict(self) -> dict:
        return {"engine": "fake", "state": "COMPLETED"}


class _Result:
    def __init__(self, state: EngineState = EngineState.COMPLETED):
        self.state = state
        self.metadata = _Meta()


class _FakeAdapter:
    def __init__(self, name: str, state: EngineState = EngineState.INSTALLED,
                 result: _Result | None = None, raises: Exception | None = None):
        self.name = name
        self._state = state
        self._result = result or _Result()
        self._raises = raises
        self.calls = 0
        self.kwargs: dict | None = None

    def verify_health(self) -> Health:
        return Health(state=self._state, detail=f"{self.name} fake health")

    def execute_scan(self, target: str, **kwargs):
        self.calls += 1
        self.kwargs = kwargs
        if self._raises is not None:
            raise self._raises
        return self._result

    def normalize_findings(self, result) -> list[dict]:
        return [{"title": "fake lead", "category": "authorization",
                 "source_location": "Vault.sol:1"}]


def _patch(monkeypatch, adapters: dict[str, _FakeAdapter]) -> None:
    monkeypatch.setattr(stage, "get_adapter",
                        lambda name, work, config=None: adapters[name])


def test_missing_engine_is_not_invoked(monkeypatch, tmp_path):
    fake = _FakeAdapter("echidna", state=EngineState.MISSING)
    _patch(monkeypatch, {"echidna": fake})
    report = stage.run_engine_stage(str(tmp_path), compatibility=object(),
                                    engines=("echidna",))
    entry = report.entries[0]
    assert entry.state == "MISSING"
    assert entry.invoked is False
    assert fake.calls == 0
    assert report.findings == []


def test_no_record_blocks_before_invocation(monkeypatch, tmp_path):
    fake = _FakeAdapter("echidna")
    _patch(monkeypatch, {"echidna": fake})
    report = stage.run_engine_stage(str(tmp_path), compatibility=None,
                                    engines=("echidna",))
    entry = report.entries[0]
    assert entry.state == "BLOCKED"
    assert entry.invoked is False
    assert fake.calls == 0
    assert "fails closed" in entry.detail


def test_record_runs_engine_and_returns_leads(monkeypatch, tmp_path):
    fake = _FakeAdapter("echidna")
    _patch(monkeypatch, {"echidna": fake})
    record = object()
    report = stage.run_engine_stage(str(tmp_path), compatibility=record,
                                    engines=("echidna",), options={"timeout_s": 5})
    entry = report.entries[0]
    assert entry.invoked is True
    assert entry.state == "COMPLETED"
    assert fake.calls == 1
    assert fake.kwargs["compatibility"] is record
    assert fake.kwargs["timeout_s"] == 5
    assert report.findings[0]["engine"] == "echidna"
    assert "LEADS ONLY" in report.verdict_line()


def test_engine_failure_is_recorded_not_raised(monkeypatch, tmp_path):
    fake = _FakeAdapter("echidna", raises=RuntimeError("boom"))
    _patch(monkeypatch, {"echidna": fake})
    report = stage.run_engine_stage(str(tmp_path), compatibility=object(),
                                    engines=("echidna",))
    entry = report.entries[0]
    assert entry.state == "FAILED"
    assert entry.invoked is False
    assert "boom" in entry.detail
    assert fake.calls == 1


def test_compatibility_error_is_blocked(monkeypatch, tmp_path):
    class CompatibilityError(RuntimeError):
        pass

    fake = _FakeAdapter("echidna", raises=CompatibilityError("no record"))
    _patch(monkeypatch, {"echidna": fake})
    report = stage.run_engine_stage(str(tmp_path), compatibility=object(),
                                    engines=("echidna",))
    assert report.entries[0].state == "BLOCKED"


def test_verdict_is_never_clean(monkeypatch, tmp_path):
    fake = _FakeAdapter("echidna")
    _patch(monkeypatch, {"echidna": fake})
    report = stage.run_engine_stage(str(tmp_path), compatibility=object(),
                                    engines=("echidna",))
    # Make the engine report no findings: the verdict must still not claim safety.
    report.entries[0].findings = []
    verdict = report.verdict_line().lower()
    assert "clean" not in verdict
    assert "not found within budget" in verdict


def test_empty_source_is_refused():
    with pytest.raises(ValueError):
        stage.run_engine_stage("", compatibility=object())


def test_cli_stage_exits_two_when_nothing_can_run(tmp_path, capsys):
    rc = main(["engines", "stage", "--source", str(tmp_path), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 2
    assert payload["invoked"] == []
    verdict = payload["verdict"].lower()
    assert verdict.startswith("not run")
    assert "not a clean target" in verdict
