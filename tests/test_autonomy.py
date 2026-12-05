"""The mission runner: authorization, scope, budget, and honest verdicts."""

from blackheart.autonomy import MissionSpec, TargetSpec, run_mission
from blackheart.toolchain.enforce import self_test_record

CORPUS = "harnesses/historical-corpus"


def _spec(**kwargs) -> MissionSpec:
    authorization = kwargs.pop("authorization", {
        "program": "corpus", "authorized_by": "operator", "scope": [CORPUS]})
    targets = kwargs.pop("targets", [TargetSpec(path=CORPUS)])
    return MissionSpec(name="corpus-mission", authorization=authorization,
                       targets=targets, **kwargs)


def test_mission_refuses_without_authorization() -> None:
    calls: list[str] = []
    spec = _spec(authorization={})
    report = run_mission(spec, drive_fn=lambda *a, **k: calls.append(a[0]))
    assert report.verdict == "REFUSED"
    assert report.authorized is False
    assert calls == []


def test_mission_refuses_a_target_outside_the_scope() -> None:
    calls: list[str] = []
    spec = _spec(targets=[TargetSpec(path="tests/fixtures/token")])
    report = run_mission(spec, drive_fn=lambda *a, **k: calls.append(a[0]))
    assert report.verdict == "REFUSED"
    assert report.targets[0].status == "REFUSED"
    assert calls == []


def test_mission_budget_exhausted_runs_nothing() -> None:
    calls: list[str] = []
    spec = _spec(budget=0)
    report = run_mission(spec, drive_fn=lambda *a, **k: calls.append(a[0]))
    assert report.verdict == "BUDGET_EXHAUSTED"
    assert calls == []


def test_mission_runs_the_scope_and_reports_findings() -> None:
    report = run_mission(_spec(budget=10), compatibility=self_test_record())
    assert report.authorized is True
    assert report.verdict == "FOUND"
    assert report.targets[0].status == "FOUND"
    assert report.targets[0].contracts > 0
    assert len(report.findings) >= 1


def test_mission_findings_are_leads_not_confirmations() -> None:
    report = run_mission(_spec(budget=10), compatibility=self_test_record())
    assert report.verdict != "CONFIRMED"
    for entry in report.findings:
        assert "CONFIRMED" not in str(entry["finding"].get("status", ""))
