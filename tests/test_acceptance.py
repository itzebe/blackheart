"""Acceptance tests for the engine's discoverability, gating, and portability."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from blackheart.cli import main


def test_skills_and_agents_are_discoverable(repo_root: Path):
    skills = sorted(p.parent.name for p in (repo_root / "skills").glob("*/SKILL.md"))
    agents = sorted(p.stem for p in (repo_root / "agents").glob("*.md"))
    assert "blackheart" in skills
    assert len(skills) >= 5
    assert len(agents) >= 12
    for name in ["attacker-strategy-agent", "independent-verification-agent",
                 "evidence-and-bounty-report-agent"]:
        assert name in agents


def test_cli_agents_command_lists_them(repo_root: Path, capsys):
    assert main(["agents"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert "blackheart" in payload["skills"]
    assert "attacker-strategy-agent" in payload["agents"]


def test_skill_frontmatter_is_valid(repo_root: Path):
    for skill in (repo_root / "skills").glob("*/SKILL.md"):
        text = skill.read_text(encoding="utf-8")
        assert text.startswith("---"), f"{skill} missing frontmatter"
        fm = text.split("---", 2)[1]
        assert "name:" in fm and "description:" in fm


def test_agent_frontmatter_is_valid(repo_root: Path):
    for agent in (repo_root / "agents").glob("*.md"):
        text = agent.read_text(encoding="utf-8")
        assert text.startswith("---"), f"{agent} missing frontmatter"
        fm = text.split("---", 2)[1]
        assert "name:" in fm and "description:" in fm


def test_campaign_is_blocked_for_unauthorized_asset(tmp_path):
    from blackheart.authz import new_record
    from blackheart.campaign import Campaign
    from blackheart.objectives import TargetProfile

    rec = new_record("eng", "immunefi", "https://x", "https://scope")
    rec.assets = {"asset-a": "UNKNOWN"}
    camp = Campaign("eng", TargetProfile(name="t"), rec, tmp_path)
    result = camp.run_active("asset-a")
    assert not result.allowed
    assert result.blocked_reason
    # Nothing active ran.
    assert result.objectives == []


@pytest.mark.skipif(
    shutil.which("forge") is None,
    reason="forge not on PATH; the reference engagement needs Foundry",
)
def test_cli_engagement_end_to_end(tmp_path, repo_root: Path, erc4626_harness_ready: bool):
    """The full engine must run from the CLI and produce a CONFIRMED finding."""
    if not erc4626_harness_ready:
        pytest.skip(
            "erc4626 harness dependencies missing; run: "
            "cd harnesses/erc4626 && forge install foundry-rs/forge-std"
        )
    rc = main(["engagement", "--workdir", str(tmp_path / "eng")])
    assert rc == 0
    summary = json.loads((tmp_path / "eng" / "reference-engagement-summary.json").read_text())
    assert summary["finding"]["classification"] == "CONFIRMED"
    assert summary["stages"]["forge"]["poc"]["passed"] >= 2
    assert summary["stages"]["forge"]["invariants_vulnerable"]["failed"] >= 1
    assert summary["stages"]["forge"]["invariants_safe"]["failed"] == 0
    assert summary["stages"]["report_path"]


def test_no_paid_service_required(repo_root: Path):
    """The whole engine imports and runs with only the standard library."""
    pyproject = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
    assert 'dependencies = []' in pyproject
