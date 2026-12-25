"""Semgrep adapter: exit-code contract, SARIF normalisation, honest failure.

The unit tests use a synthetic SARIF report shaped like Semgrep's real output
(``runs[].results[]`` plus ``runs[].tool.driver.rules[]``), so the parser and the
severity/CWE/category mapping are proven without a toolchain. The live test runs
the real binary when it is installed and is marked ``slow`` so the default suite
stays fast; it proves the adapter can *produce* output, not only consume it.
"""

from __future__ import annotations

import json

import pytest

from blackheart.engines import get_adapter
from blackheart.engines.contract import ExecutionMetadata, ExecutionResult
from blackheart.engines.semgrep import SemgrepAdapter, _category_for, _cwe_for
from blackheart.engines.solidity.base import SolidityEngineAdapter, resolve_tool


def _semgrep_sarif() -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Semgrep",
                        "rules": [
                            {
                                "id": "python.lang.security.audit.subprocess-shell-true",
                                "defaultConfiguration": {"level": "error"},
                                "properties": {
                                    "precision": "medium",
                                    "tags": ["CWE-78: OS Command Injection", "security"],
                                },
                            },
                            {
                                "id": "generic.secrets.security.detected-private-key",
                                "defaultConfiguration": {"level": "warning"},
                                "properties": {"tags": ["CWE-798: Use of Hard-coded Credentials"]},
                            },
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "python.lang.security.audit.subprocess-shell-true",
                        "message": {"text": "Found 'subprocess' with 'shell=True'."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/runner.py"},
                                    "region": {"startLine": 3, "startColumn": 5},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "generic.secrets.security.detected-private-key",
                        "message": {"text": "Private key detected."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "config/keys.py"},
                                    "region": {"startLine": 12},
                                }
                            }
                        ],
                    },
                ],
            }
        ],
    }


def _result(records, *, exit_code=0, version="1.189.0", artifacts=None) -> ExecutionResult:
    return ExecutionResult(
        metadata=ExecutionMetadata(
            engine="semgrep",
            version=version,
            argv=["semgrep"],
            cwd="/tmp",
            started_at="2026-01-01T00:00:00+00:00",
            finished_at="2026-01-01T00:00:01+00:00",
            exit_code=exit_code,
            target="/tmp/target",
        ),
        artifacts=artifacts or {},
        raw_records=list(records),
    )


def test_semgrep_is_registered_as_an_adapter():
    adapter = get_adapter("semgrep", "/tmp")
    assert isinstance(adapter, SemgrepAdapter)
    assert isinstance(adapter, SolidityEngineAdapter)


def test_exit_code_contract_is_unambiguous():
    adapter = get_adapter("semgrep", "/tmp")
    assert 0 in adapter.CLEAN_EXIT_CODES
    assert 1 in adapter.FINDING_EXIT_CODES
    # A config/target failure (>=2) is neither clean nor a finding.
    assert 2 not in adapter.CLEAN_EXIT_CODES
    assert 2 not in adapter.FINDING_EXIT_CODES
    state, reason = adapter._classify_exit(2, False, False, parsed=False)
    assert state.value == "FAILED"


def test_normalisation_maps_severity_cwe_and_category(tmp_path):
    sarif = tmp_path / "semgrep.sarif"
    sarif.write_text(json.dumps(_semgrep_sarif()), encoding="utf-8")
    adapter = get_adapter("semgrep", str(tmp_path), config={"sarif_out": str(sarif)})
    artifacts, records = adapter._collect(tmp_path)
    assert records is not None and len(records) == 2
    findings = adapter.normalize_findings(
        _result(records, artifacts={"semgrep.sarif": str(sarif)}))
    by_rule = {f.raw["ruleId"]: f for f in findings}

    cmd = by_rule["python.lang.security.audit.subprocess-shell-true"]
    assert cmd.severity == "high"          # error -> high
    assert cmd.cwe == "CWE-78"
    assert cmd.category == "command-injection"
    assert cmd.source_location == "src/runner.py:3"
    assert cmd.component == "runner"
    assert cmd.reproduction_status == "not_attempted"
    assert cmd.exploit_steps == []         # a rule match invents no steps

    secret = by_rule["generic.secrets.security.detected-private-key"]
    assert secret.severity == "medium"     # warning -> medium
    assert secret.cwe == "CWE-798"
    assert secret.category == "hardcoded-secret"


def test_category_and_cwe_helpers_are_honest():
    assert _category_for("sol.reentrancy-eth") == "reentrancy"
    assert _category_for("some.unknown.rule") == "static-analysis"
    assert _cwe_for({}) == ""
    assert _cwe_for({"properties": {"tags": ["CWE-89: SQLi"]}}) == "CWE-89"


def test_an_unparseable_artifact_is_not_a_clean_scan(tmp_path):
    adapter = get_adapter("semgrep", str(tmp_path))
    junk = tmp_path / "semgrep.sarif"
    junk.write_text("not json", encoding="utf-8")
    adapter.config["sarif_out"] = str(junk)
    artifacts, records = adapter._collect(tmp_path)
    assert records is None
    state, _ = adapter._classify_exit(0, False, False, parsed=records is not None)
    assert state.value == "PARTIAL"


@pytest.mark.skipif(resolve_tool("semgrep") is None, reason="semgrep not installed")
@pytest.mark.live
def test_semgrep_runs_for_real_and_reports_a_known_pattern(tmp_path):
    (tmp_path / "vuln.py").write_text(
        "import subprocess\n"
        "def run(user_input):\n"
        "    subprocess.call(user_input, shell=True)\n",
        encoding="utf-8",
    )
    adapter = get_adapter("semgrep", str(tmp_path), config={"config": "p/python"})
    execution = adapter.execute_scan(str(tmp_path), timeout_s=180)
    assert execution.state.value in ("COMPLETED", "PARTIAL")
    findings = adapter.normalize_findings(execution)
    assert any("subprocess" in f.raw.get("ruleId", "") for f in findings)
