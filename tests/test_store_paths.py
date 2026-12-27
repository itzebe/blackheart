"""The durable stores must be movable, and the suite must move them.

A fixture run and an operator run of the same witness share the finding id, so a
suite that writes to the operator's store silently rewrites a live record.
"""

from __future__ import annotations

import os


from blackheart import store_paths
from blackheart.pipeline import PipelineConfig


def test_the_defaults_are_the_repository_tree(monkeypatch):
    for kind in ("findings", "evidence", "reports"):
        monkeypatch.delenv(f"BLACKHEART_{kind.upper()}_ROOT", raising=False)
    assert store_paths.findings_root() == "research/private/findings"
    assert store_paths.evidence_root() == "research/private/evidence"
    assert store_paths.reports_root() == "research/private/reports"


def test_a_pipeline_config_honours_the_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("BLACKHEART_FINDINGS_ROOT", str(tmp_path / "f"))
    monkeypatch.setenv("BLACKHEART_EVIDENCE_ROOT", str(tmp_path / "e"))
    config = PipelineConfig()
    assert config.findings_root == str(tmp_path / "f")
    assert config.evidence_root == str(tmp_path / "e")
    # An explicit value still wins; the environment is only the default.
    explicit = PipelineConfig(findings_root=str(tmp_path / "x"))
    assert explicit.findings_root == str(tmp_path / "x")


def test_the_suite_never_writes_into_the_repository_tree():
    """The autouse fixture moved every store away from the checkout."""
    root = os.environ.get("BLACKHEART_FINDINGS_ROOT", "")
    assert root and "research/private" not in root, root
    assert not str(PipelineConfig().findings_root).startswith("research/")
