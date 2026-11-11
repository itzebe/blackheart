"""CLI tests for the multi-model intelligence commands (mission Part 10)."""

from __future__ import annotations

import json

from blackheart.cli import main


def test_models_list(capsys):
    rc = main(["models", "list"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "openrouter" in out and "groq" in out
    assert "no quota here is unlimited" in out


def test_models_list_json(capsys):
    rc = main(["models", "list", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert {row["provider"] for row in data} >= {"openrouter", "groq", "local"}


def test_models_health_zero_provider(capsys):
    rc = main(["models", "health"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "zero-provider mode" in out


def test_models_route(capsys):
    rc = main(["models", "route"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "hypothesis-generator" in out
    assert "simulated" in out  # no keys -> simulated


def test_models_route_explain(capsys):
    rc = main(["models", "route", "--role", "hypothesis-generator"])
    data = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert data["role"] == "hypothesis-generator"
    assert "requirement" in data


def test_models_usage(capsys, tmp_path):
    rc = main(["models", "usage", "--ledger", str(tmp_path / "usage.jsonl")])
    out = capsys.readouterr().out
    assert rc == 0
    assert "requests:" in out


def test_models_benchmark(capsys, tmp_path):
    rc = main(["models", "benchmark", "--out", str(tmp_path / "bench.json")])
    out = capsys.readouterr().out
    assert rc == 0
    assert "simulated" in out
    assert (tmp_path / "bench.json").exists()


def test_models_gate_a_partial_without_credentials(capsys, tmp_path):
    rc = main(["models", "gate-a", "--dir", str(tmp_path / "gate-a")])
    out = capsys.readouterr().out
    assert rc == 0
    assert "GATE A - PARTIAL" in out
    assert "live probes need both credentials" in out
    assert "secret egress" in out


def test_models_gate_a_json_writes_report(capsys, tmp_path):
    out_file = tmp_path / "report.json"
    rc = main(["models", "gate-a", "--dir", str(tmp_path / "gate-a"),
               "--json", "--out", str(out_file)])
    data = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert data["gate"] == "A"
    assert data["status"] == "GATE A - PARTIAL"
    assert data["credentials"] == {"gemini": False, "groq": False}
    assert out_file.exists()


def test_research_evaluate(capsys, tmp_path):
    rc = main(["research", "evaluate", "--dir", str(tmp_path / "ev"),
               "--runs", "120", "--steps", "6"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "MODEL BENCHMARK" in out
    assert "CONTROLLED CYCLE" in out
    assert "simulated=yes" in out


def test_research_memory_summary(capsys, tmp_path):
    rc = main(["research", "memory", "summary", "--dir", str(tmp_path / "ev")])
    data = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert "total" in data and "by_kind" in data


def test_research_learn(capsys, tmp_path):
    main(["research", "learn", "--dir", str(tmp_path / "ev")])
    out = capsys.readouterr().out
    assert "ROUTING BENCHMARK" in out
    # The declared scenario demonstrates the improvement.
    assert "declared speed-vs-quality" in out


def test_research_improve_never_pushes(capsys, tmp_path):
    main(["research", "improve", "--dir", str(tmp_path / "ev"),
          "--out", str(tmp_path / "improve")])
    out = capsys.readouterr().out
    assert "push is NEVER automatic" in out
    data = json.loads(out[:out.rindex("}") + 1])
    assert data["plan"]["push"] is False
