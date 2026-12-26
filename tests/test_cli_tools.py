"""Tests for the portability/health check and the generic class demonstration."""

from __future__ import annotations

import json

from blackheart.cli import main
from blackheart.demonstrations import run_class_demonstration


def test_doctor_reports_healthy(repo_root, tmp_path, capsys):
    # A valid registry file so the check does not depend on a prior install.
    reg = tmp_path / "registry.json"
    reg.write_text(json.dumps({"tools": [{"name": "forge", "status": "functional"}]}))
    rc = main(["doctor", "--registry", str(reg)])
    out = capsys.readouterr().out
    assert "targets>=10" in out
    assert "agents>=14" in out
    assert rc == 0


def test_doctor_flags_unreadable_registry(repo_root, tmp_path, capsys):
    bad = tmp_path / "not-json.json"
    bad.write_text("this is not json")
    rc = main(["doctor", "--registry", str(bad)])
    assert rc == 1, "a corrupt registry must be reported as an issue"


def test_doctor_never_claims_healthy_with_pending_setup(repo_root, tmp_path, capsys):
    """An incomplete install must not print a bare 'healthy'.

    The discovery layout is post-install setup, so a fresh clone is not a hard
    failure -- but the doctor must not falsely report a ready installation either.
    """
    reg = tmp_path / "registry.json"
    reg.write_text(json.dumps({"tools": [{"name": "forge", "status": "functional"}]}))
    rc = main(["doctor", "--registry", str(reg)])
    out = capsys.readouterr().out
    if "[!!] openhands discovery layout" in out:
        assert "\nhealthy\n" not in out
        assert "setup incomplete" in out
    assert rc == 0


def test_demonstrate_produces_confirmed_finding(tmp_path, capsys):
    rc = main([
        "demonstrate", "--pair", "lending-oracle/lending-oracle-guarded",
        "--runs", "400", "--workdir", str(tmp_path / "demo"),
    ])
    assert rc == 0
    summary = json.loads((tmp_path / "demo" / "demonstration-summary.json").read_text())
    assert summary["status"] == "CONFIRMED"
    assert summary["guarded_failures"] == 0
    assert summary["vulnerable_failures"] >= 1
    assert summary["submission_ready"] is True
    assert summary["report_path"]
    # The finding must be built from real engine output, not placeholders.
    assert summary["finding"]["reproduction_steps"]
    assert "seed=" in summary["finding"]["poc_path"]
    # The finding carries the universal value account, and the impact text is
    # priced from it (never an assumed consequence).
    assert summary["economic"]["tracked"] is True
    assert summary["finding"]["economic"] == summary["economic"]


def test_demonstrate_rejects_unknown_pair(tmp_path):
    import pytest

    with pytest.raises(ValueError):
        run_class_demonstration(tmp_path, pair="nope/nope")


def test_demonstrate_every_pair_confirms(tmp_path):
    """Every registered pair must reach a CONFIRMED finding end to end."""
    from blackheart.invariants import DIFFERENTIAL_PAIRS

    for vuln, guard, _hyp in DIFFERENTIAL_PAIRS:
        summary = run_class_demonstration(
            tmp_path / f"{vuln}", pair=f"{vuln}/{guard}", runs=300, steps_per_run=10
        )
        assert summary["status"] == "CONFIRMED", f"{vuln} did not confirm"
        assert summary["guarded_failures"] == 0
        assert summary["report_path"]


def test_tools_verify_fails_closed_when_a_tool_is_missing(tmp_path, monkeypatch):
    """A missing scanner must not read as a working toolchain.

    The command printed a warning and exited 0, so CI's "Tools verify reports
    zero missing" step could never fail and a host with half its scanners gone
    looked healthy. The exit code is the contract; it now matches the words.
    """
    from blackheart.models import ToolRecord
    from blackheart.tools import ToolRegistry

    monkeypatch.setattr(
        ToolRegistry, "verify_all",
        lambda self: [ToolRecord(name="semgrep", status="missing")])
    assert main(["tools", "verify", "--out", str(tmp_path / "r.json")]) == 1

    monkeypatch.setattr(
        ToolRegistry, "verify_all",
        lambda self: [ToolRecord(name="forge", status="functional")])
    assert main(["tools", "verify", "--out", str(tmp_path / "r.json")]) == 0


def test_tools_verify_declares_a_licence_gated_tool_instead_of_failing(tmp_path, monkeypatch, capsys):
    """CodeQL's absence is a licence decision, not a broken install.

    No script in this repository may accept a licence on the operator's behalf,
    so `install.sh` prints the manual step and the tool stays `missing`. The
    command said so and exited 1 anyway, which made CI's "zero missing" claim
    fail on a correctly configured host. The exemption is **declared in code**
    (`tools.LICENCE_GATED_INSTALL`) and printed with its exact step; every other
    absent tool still fails.
    """
    from blackheart.models import ToolRecord
    from blackheart.tools import ToolRegistry

    monkeypatch.setattr(
        ToolRegistry, "verify_all",
        lambda self: [ToolRecord(name="codeql", status="missing"),
                      ToolRecord(name="forge", status="functional")])
    assert main(["tools", "verify", "--out", str(tmp_path / "r.json")]) == 0
    err = capsys.readouterr().err
    assert "licence-gated (declared, not a broken install): codeql" in err
    assert "codeql-cli-binaries" in err

    # `--strict` refuses the exemption for a job that wants every binary present.
    assert main(["tools", "verify", "--out", str(tmp_path / "r.json"),
                 "--strict"]) == 1


def test_tools_verify_still_fails_on_an_ordinary_tool_beside_a_gated_one(tmp_path, monkeypatch, capsys):
    from blackheart.models import ToolRecord
    from blackheart.tools import ToolRegistry

    monkeypatch.setattr(
        ToolRegistry, "verify_all",
        lambda self: [ToolRecord(name="codeql", status="missing"),
                      ToolRecord(name="semgrep", status="missing")])
    assert main(["tools", "verify", "--out", str(tmp_path / "r.json")]) == 1
    err = capsys.readouterr().err
    assert "tools not usable: semgrep" in err
    assert "tools not usable: semgrep, codeql" not in err
