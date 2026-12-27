"""CI gating: `scan --fail-on-severity` and the ready-to-use workflow.

The honest weak point was "no CI integration / operational friction": `scan`
could only fail on *any* lead (`--fail-on-lead`), which is too noisy for a real
pipeline. `--fail-on-severity LEVEL` lets a pipeline fail on HIGH/CRITICAL only,
and `docs/CI_INTEGRATION.md` + `.github/workflows/blackheart-scan.yml` ship the
wiring. These tests pin the exit-code contract and couple the workflow to the
commands that actually exist.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = "tests/fixtures/token"  # 3 HIGH leads, 0 critical/medium/low


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "blackheart", *args],
        cwd=ROOT, capture_output=True, text=True)


def test_high_threshold_fails_on_a_high_lead():
    assert run("scan", FIXTURE, "--fail-on-severity", "high").returncode == 1


def test_low_threshold_fails_on_a_high_lead():
    assert run("scan", FIXTURE, "--fail-on-severity", "low").returncode == 1


def test_critical_threshold_passes_when_only_high_exists():
    # A threshold must discriminate: 3 HIGH leads are below CRITICAL.
    assert run("scan", FIXTURE, "--fail-on-severity", "critical").returncode == 0


def test_no_threshold_passes():
    assert run("scan", FIXTURE).returncode == 0


def test_the_sarif_path_also_gates(tmp_path: Path):
    out = tmp_path / "out.sarif"
    result = run("scan", FIXTURE, "--sarif", str(out),
                 "--fail-on-severity", "high")
    assert result.returncode == 1
    assert out.exists() and "sarif" in out.read_text(encoding="utf-8").lower()


def test_help_lists_the_gate():
    assert "--fail-on-severity" in run("scan", "--help").stdout


def test_the_ci_template_and_doc_reference_the_real_command():
    template = ROOT / "docs" / "ci" / "blackheart-scan.yml"
    doc = ROOT / "docs" / "CI_INTEGRATION.md"
    assert template.exists(), "the CI workflow template is missing"
    assert doc.exists(), "the CI integration doc is missing"
    text = template.read_text(encoding="utf-8")
    assert "blackheart scan" in text
    assert "--fail-on-severity" in text
    assert "sarif" in text.lower()
    assert "--fail-on-severity" in doc.read_text(encoding="utf-8")
