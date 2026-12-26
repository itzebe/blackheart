"""A multi-location engine's data-flow path survives into the SARIF export.

CodeQL reports ``codeFlows`` (source -> sink) and ``relatedLocations``; the
normalised finding used to keep only one location, so the export said *where* a
defect was and lost *why the engine thought it was reachable*. These are the
acceptance bars, and the negative matters as much as the positive: a
single-location finding must emit neither key, because a synthesised flow would be
evidence no engine produced.
"""

from __future__ import annotations

import json
from pathlib import Path

from blackheart.engines.codeql import CodeQLAdapter
from blackheart.engines.orchestrator import FindingCluster, OrchestrationResult
from blackheart.engines.report import render_sarif
from blackheart.engines.schema import NormalizedFinding


def _cluster(finding: NormalizedFinding) -> FindingCluster:
    return FindingCluster(fingerprint=finding.fingerprint or "f",
                          cluster_id="C1", representative=finding,
                          members=[finding],
                          sources=[finding.source_engine])


def _log(finding: NormalizedFinding) -> dict:
    result = OrchestrationResult(target="t")
    result.clusters = [_cluster(finding)]
    return json.loads(render_sarif(result))


def _result(finding_id: str, flows, related):
    return _log(NormalizedFinding(
        source_engine="codeql", title="py/command-line-injection",
        description="user input reaches subprocess", cwe="CWE-78", severity="error",
        source_location="app/app.py:12", code_flows=flows,
        related_locations=related))


def test_a_data_flow_path_is_exported_as_sarif_code_flows():
    sarif = _result("a", [["app/app.py:6", "app/app.py:12"]], [])
    entry = sarif["runs"][0]["results"][0]
    steps = entry["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [s["location"]["physicalLocation"]["region"]["startLine"] for s in steps] == [6, 12]
    assert steps[0]["location"]["physicalLocation"]["artifactLocation"]["uri"] == "app/app.py"


def test_related_locations_are_exported_with_ids():
    sarif = _result("b", [], ["app/helpers.py:3"])
    entry = sarif["runs"][0]["results"][0]
    related = entry["relatedLocations"]
    assert related[0]["id"] == 1
    assert related[0]["physicalLocation"]["artifactLocation"]["uri"] == "app/helpers.py"
    assert related[0]["physicalLocation"]["region"]["startLine"] == 3


def test_a_single_location_finding_emits_neither_key():
    sarif = _result("c", [], [])
    entry = sarif["runs"][0]["results"][0]
    assert "codeFlows" not in entry
    assert "relatedLocations" not in entry


def test_the_codeql_adapter_reads_its_own_sarif_record():
    """The reader and the writer use one spelling: ``path:line``."""
    record = {
        "ruleId": "py/command-line-injection",
        "message": {"text": "input reaches a shell"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "app/app.py"}, "region": {"startLine": 12}}}],
        "relatedLocations": [{"physicalLocation": {
            "artifactLocation": {"uri": "app/helpers.py"}, "region": {"startLine": 3}}}],
        "codeFlows": [{"threadFlows": [{"locations": [
            {"location": {"physicalLocation": {
                "artifactLocation": {"uri": "app/app.py"}, "region": {"startLine": 6}}}},
            {"location": {"physicalLocation": {
                "artifactLocation": {"uri": "app/app.py"}, "region": {"startLine": 12}}}},
        ]}]}],
    }
    finding = _adapter()._normalize_one(record, "2.27.7", _fake_result(),
                                        "codeql.sarif")
    assert finding is not None
    assert finding.code_flows == [["app/app.py:6", "app/app.py:12"]]
    assert finding.related_locations == ["app/helpers.py:3"]
    # And the flow survives a round trip through the record dict.
    assert NormalizedFinding.from_dict(finding.to_dict()).code_flows == finding.code_flows


def test_an_empty_thread_flow_is_no_flow():
    record = {"ruleId": "py/x", "message": {"text": "m"},
              "locations": [{"physicalLocation": {
                  "artifactLocation": {"uri": "a.py"}, "region": {"startLine": 1}}}],
              "codeFlows": [{"threadFlows": [{"locations": []}]}]}
    finding = _adapter()._normalize_one(record, "2.27.7", _fake_result(), "")
    assert finding is not None
    assert finding.code_flows == []


def _adapter():
    import tempfile

    return CodeQLAdapter(tempfile.mkdtemp(prefix="codeql-test-"))


def _fake_result():
    from blackheart.engines.contract import (EngineState, ExecutionMetadata,
                                             ExecutionResult)

    return ExecutionResult(metadata=ExecutionMetadata(
        engine="codeql", version="2.27.7", argv=["codeql"], cwd=".",
        started_at="2026-01-01T00:00:00Z", state=EngineState.COMPLETED,
        target="t"))
