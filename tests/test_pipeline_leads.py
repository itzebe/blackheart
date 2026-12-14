"""The pipeline must not drop the scanner's leads.

``ingest`` reports the scanner's leads; ``pipeline --source`` used to ignore them,
so the same tree could read ``NO_VIOLATION`` from the pipeline and
``unguarded-state-changer`` from the scanner. A bounded negative that hides a lead
it did not certify is the false-clean the doctrine forbids.
"""
from __future__ import annotations

from blackheart.pipeline import PipelineConfig, PipelineResult, run_source_pipeline


def _flagged_tree(tmp_path):
    (tmp_path / "V.sol").write_text(
        "pragma solidity ^0.8.19;\n"
        "contract V {\n"
        "    mapping(address => uint256) public balanceOf;\n"
        "    uint256 public totalSupply;\n"
        "    function mint(address to, uint256 a) external {\n"
        "        balanceOf[to] += a; totalSupply += a;\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    return tmp_path


def test_no_violation_is_qualified_by_uncertified_leads():
    result = PipelineResult(address="local:V", chain_id=0, status="NO_VIOLATION",
                            leads=[{"rule": "unguarded-state-changer"}])
    line = result.verdict_line()
    assert "scanner lead(s) remain uncertified" in line
    assert "unguarded-state-changer" in line
    assert "not a clean target" in line


def test_no_violation_without_leads_has_no_suffix():
    result = PipelineResult(address="local:V", chain_id=0, status="NO_VIOLATION")
    assert "scanner lead(s)" not in result.verdict_line()


def test_source_pipeline_carries_scanner_leads(tmp_path):
    root = _flagged_tree(tmp_path)
    result = run_source_pipeline(PipelineConfig(source_path=str(root), max_depth=2))
    assert result.leads, "the pipeline dropped the scanner leads"
    assert any(lead.get("rule") for lead in result.leads)
    if result.status == "NO_VIOLATION":
        assert "scanner lead(s) remain uncertified" in result.verdict_line()


def test_source_pipeline_can_skip_leads(tmp_path):
    root = _flagged_tree(tmp_path)
    result = run_source_pipeline(
        PipelineConfig(source_path=str(root), max_depth=2, scan_leads=False))
    assert result.leads == []
