"""Acceptance bar for the operating restrictions.

A restriction that is only prose is a good intention. These tests hold the
module to a contract: the generated document equals the renderer, every named
enforcement point exists, the merge restriction is bound to the workflow that
actually implements it, and the command works.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from blackheart import mandate

ROOT = Path(__file__).resolve().parent.parent


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "blackheart", *args],
        capture_output=True, text=True, cwd=ROOT, timeout=120,
    )


def test_the_document_is_generated_from_the_module() -> None:
    doc = ROOT / "docs/RESTRICTIONS.md"
    assert doc.exists(), "docs/RESTRICTIONS.md is generated and committed"
    assert doc.read_text(encoding="utf-8") == mandate.render_markdown(), (
        "docs/RESTRICTIONS.md drifted from blackheart/mandate.py; "
        "run `blackheart restrictions --write docs/RESTRICTIONS.md`"
    )


def test_the_contract_is_intact() -> None:
    assert mandate.check() == []


def test_every_restriction_names_a_real_enforcement_point() -> None:
    for r in mandate.RESTRICTIONS:
        assert r.enforced_by, r.key
        for path in r.enforced_by:
            assert (ROOT / path).exists(), f"{r.key}: {path} is gone"


def test_the_restrictions_cover_the_named_safety_floor() -> None:
    """Deleting a restriction must fail the build, not the audit."""
    required = {
        "scope-authorizes-every-action",
        "read-only-only-when-required",
        "no-destructive-or-degrading-testing",
        "never-fabricate-evidence",
        "a-source-witness-is-not-a-deployment",
        "no-numeric-eligibility-threshold",
        "never-exfiltrate-secrets-or-findings",
        "a-lead-is-never-a-finding",
        "auto-merge-only-a-verified-change",
        "stop-at-the-boundary",
    }
    keys = {r.key for r in mandate.RESTRICTIONS}
    assert keys == required
    for key in required:
        r = mandate.restriction_for(key)
        assert r is not None
        assert r.may_not and r.why and r.if_broken and r.rule


def test_the_merge_restriction_is_bound_to_the_gate_and_the_workflows() -> None:
    """The claim 'main only takes verified changes' is checked against the code."""
    # The conditions live in the tested module, and the workflows delegate to it:
    # a workflow that stops calling the gate is broken even when the gate is
    # intact, and the reverse is true as well.
    gate = (ROOT / "blackheart/mergegate.py").read_text(encoding="utf-8")
    assert "cross_repository" in gate          # a fork is refused
    assert "pr.draft" in gate                  # a draft waits
    assert "no-automerge" in gate              # the operator's veto
    assert "--match-head-commit" in gate       # the head it verified is the head it merges
    assert 'parent_conclusion != "success"' in gate  # no revert without attribution
    for name, call in (
        ("auto-merge.yml", "mergegate decide"),
        ("auto-pr.yml", "mergegate open-pr"),
        ("rescue-main.yml", "mergegate rescue"),
    ):
        workflow = (ROOT / f".github/workflows/{name}").read_text(encoding="utf-8")
        assert call in workflow, name
    merge = mandate.restriction_for("auto-merge-only-a-verified-change")
    assert merge is not None
    assert "blackheart/mergegate.py" in merge.enforced_by
    assert ".github/workflows/auto-merge.yml" in merge.enforced_by


def test_the_gate_refuses_a_change_that_carries_a_finding() -> None:
    from blackheart import mergegate

    for path in (
        "research/private/x/FINDING.md",
        "findings/abc.json",
        "evidence/e1.txt",
        "reports/r.md",
        "candidate.submission.json",
        "x.finding.json",
        "MISSION.md",
    ):
        assert mergegate.artifacts_in([path]) == (path,), path
    assert mergegate.artifacts_in(["blackheart/mergegate.py"]) == ()


def test_the_check_reads_the_gate_rather_than_the_yaml(tmp_path) -> None:
    """A gate that loses a condition must fail the check even if the YAML is fine."""
    assert mandate.check() == []
    original = (ROOT / "blackheart/mergegate.py").read_text(encoding="utf-8")
    try:
        (ROOT / "blackheart/mergegate.py").write_text(
            original.replace("--match-head-commit", "--match-head"), encoding="utf-8"
        )
        problems = mandate.check()
        assert any("name the head it verified" in p for p in problems)
    finally:
        (ROOT / "blackheart/mergegate.py").write_text(original, encoding="utf-8")


def test_the_command_renders_and_checks() -> None:
    rendered = run("restrictions")
    assert rendered.returncode == 0, rendered.stderr
    assert "# Operating restrictions" in rendered.stdout
    for r in mandate.RESTRICTIONS:
        assert r.title in rendered.stdout

    checked = run("restrictions", "--check")
    assert checked.returncode == 0, checked.stdout
    assert "every enforcement point on disk" in checked.stdout


def test_the_json_form_round_trips() -> None:
    result = run("restrictions", "--json")
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["count"] == len(mandate.RESTRICTIONS)
    keys = [entry["key"] for entry in payload["restrictions"]]
    assert keys == [r.key for r in mandate.RESTRICTIONS]


def test_write_produces_the_same_document(tmp_path: Path) -> None:
    target = tmp_path / "RESTRICTIONS.md"
    result = run("restrictions", "--write", str(target))
    assert result.returncode == 0, result.stderr
    assert target.read_text(encoding="utf-8") == mandate.render_markdown()


def test_agents_md_points_at_the_restrictions() -> None:
    agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    assert "blackheart restrictions" in agents
    assert "docs/RESTRICTIONS.md" in agents
    assert "blackheart/mandate.py" in agents


def test_a_broken_enforcement_point_is_reported(tmp_path: Path, monkeypatch) -> None:
    """A restriction whose mechanism vanished is a hard failure, not a warning."""
    monkeypatch.setattr(mandate, "ROOT", tmp_path)
    problems = mandate.check()
    assert any("does not exist" in p for p in problems)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-q"]))
