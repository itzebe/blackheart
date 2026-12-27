"""The arsenal planner maps languages to verified tools and never upgrades a lead."""

from __future__ import annotations

from pathlib import Path

from blackheart import arsenal
from blackheart.engines.external import ExternalOutcome
from blackheart.toolchain.enforce import self_test_record


def _tree(tmp_path: Path) -> Path:
    (tmp_path / "a.go").write_text("package a\n")
    (tmp_path / "b.py").write_text("print(1)\n")
    (tmp_path / "c.cpp").write_text("int main(){}\n")
    (tmp_path / "d.ts").write_text("export {}\n")
    (tmp_path / "e.sol").write_text("pragma solidity ^0.8.0;\n")
    deps = tmp_path / "node_modules"
    deps.mkdir()
    (deps / "x.js").write_text("var x = 1;\n")
    return tmp_path


def test_inventory_skips_dependencies(tmp_path: Path):
    counts = arsenal.inventory(_tree(tmp_path))
    assert counts["go"] == 1 and counts["python"] == 1 and counts["cpp"] == 1
    assert counts["typescript"] == 1 and counts["solidity"] == 1
    assert "javascript" not in counts  # node_modules excluded


def test_plan_maps_languages_to_tools(tmp_path: Path):
    target = arsenal.plan(_tree(tmp_path))
    assert "gosec" in target.tools and "bandit" in target.tools
    assert "cppcheck" in target.tools and "njsscan" in target.tools
    assert target.tools.count("semgrep") == 1
    assert "slither" in target.engine_hints
    assert "halmos" in target.engine_hints
    assert any(hint.startswith("blackheart ") for hint in target.engine_hints)


def test_run_plan_calls_each_tool_behind_the_gate(monkeypatch, tmp_path: Path):
    calls: list[str] = []

    def fake_run(tool, target, **kwargs):
        calls.append(tool)
        return ExternalOutcome(tool, "COMPLETED", "ran", [{"rule": "x"}])

    monkeypatch.setattr(arsenal, "run_external", fake_run)
    target = arsenal.plan(_tree(tmp_path))
    outcomes = arsenal.run_plan(target, compatibility=self_test_record(),
                                repository="blackheart")
    assert calls == list(target.tools)
    assert all(outcome.status == "COMPLETED" for outcome in outcomes)


def test_a_tool_crash_is_incomplete(monkeypatch, tmp_path: Path):
    def boom(*args, **kwargs):
        raise RuntimeError("tool died")

    monkeypatch.setattr(arsenal, "run_external", boom)
    target = arsenal.plan(_tree(tmp_path))
    outcomes = arsenal.run_plan(target, compatibility=self_test_record())
    assert outcomes and all(outcome.status == "INCOMPLETE" for outcome in outcomes)


def test_render_says_a_lead_is_not_a_finding(tmp_path: Path):
    target = arsenal.plan(_tree(tmp_path))
    text = arsenal.render_markdown(
        target, [ExternalOutcome("gosec", "COMPLETED", "1 lead", [{"rule": "G1"}])])
    assert "A lead is not a finding" in text and "gosec" in text


def test_a_target_cwd_tool_runs_in_the_target(monkeypatch, tmp_path: Path):
    seen: dict[str, str] = {}

    def fake_run(tool, target, **kwargs):
        seen[tool] = kwargs.get("cwd")
        return ExternalOutcome(tool, "COMPLETED", "ran")

    monkeypatch.setattr(arsenal, "run_external", fake_run)
    target = arsenal.Target(str(tmp_path), {"go": 1}, ("gosec",), ())
    arsenal.run_plan(target, compatibility=self_test_record())
    assert seen["gosec"] == str(tmp_path)


def test_each_tool_gets_a_record_naming_that_tool(monkeypatch, tmp_path: Path):
    seen: dict[str, str] = {}

    def fake_run(tool, target, **kwargs):
        seen[tool] = kwargs["compatibility"].tool
        return ExternalOutcome(tool, "COMPLETED", "ran")

    monkeypatch.setattr(arsenal, "run_external", fake_run)
    target = arsenal.Target(str(tmp_path), {"go": 1}, ("gosec", "semgrep"), ())
    arsenal.run_plan(target, compatibility=self_test_record())
    assert seen == {"gosec": "gosec", "semgrep": "semgrep"}
