"""The CodeQL adapter against the real CLI (``-m live``).

The unit tests prove the contract with a fake CLI. This one proves the thing a
fake cannot: that the three real commands run, that the query pack resolves, and
that a real CodeQL result normalises with a rule id, a severity and a source
line. It skips when the CLI is not installed -- a skip is not a pass.

Measured on this host: CodeQL CLI 2.27.7, python query pack 1.9.2, 172 queries
evaluated, the finding below reported in about 25 s.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.engines.codeql import CodeQLAdapter
from blackheart.engines.contract import EngineState
from blackheart.engines.solidity.base import resolve_tool
from blackheart.toolchain.enforce import self_test_record

pytestmark = pytest.mark.live

#: A file whose shape ``py/file-not-closed`` and ``py/mixed-returns`` both match
#: deterministically (an unclosed ``open`` and a bare ``pass`` fall-through).
_TARGET = '''import json


def load(path):
    try:
        return json.loads(open(path).read())
    except Exception:
        pass
'''


def _cli() -> str:
    paths = resolve_tool("codeql")
    return paths.binary if paths is not None else ""


def test_the_real_cli_creates_analyses_and_normalises(tmp_path):
    binary = _cli()
    if not binary:
        pytest.skip("codeql CLI is not installed (see the adapter's remedy); "
                    "a skip is not a pass")

    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text(_TARGET)

    adapter = CodeQLAdapter(tmp_path / "ws", config={"binary": binary})
    result = adapter.execute_scan(str(target), compatibility=self_test_record(),
                                  repository="blackheart", license="open-source",
                                  language="python", timeout_s=1800)

    assert result.metadata.state is EngineState.COMPLETED, result.metadata.note
    assert result.metadata.version, "the run must record the CLI version it used"
    assert [cmd[1:3] for cmd in result.metadata.commands] == [
        ["database", "create"], ["database", "analyze"]]
    findings = adapter.normalize_findings(result)
    assert findings, ("the deterministic unclosed-file target produced no result; "
                      "the suite or the pack version changed")
    rules = {finding.title.split(" [")[0] for finding in findings}
    assert "py/file-not-closed" in rules, sorted(rules)
    for finding in findings:
        assert finding.source_engine == "codeql"
        assert finding.engine_version
        assert ":" in finding.source_location
        # A query result is a lead: no steps, no vector, no reproduction claim.
        assert finding.reproduction_status == "not_attempted"
        assert finding.exploit_steps == [] and finding.attack_vector == ""
