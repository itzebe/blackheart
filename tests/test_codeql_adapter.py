"""The CodeQL adapter: three commands, two gates, one honest state.

CodeQL is the first adapter whose execution is not one process, so these tests
pin the things a single-argv adapter cannot get wrong:

  * the database is created *and then* analysed, with both command lines
    recorded on the run (provenance for a two-process engine),
  * the CLI licence is a gate before anything is extracted,
  * a clean database is not a clean target and a compiled language extracted
    without a build is PARTIAL, never COMPLETED,
  * a missing query pack is downloaded with CodeQL's own command and the
    analysis retried, with the attempt kept in the record,
  * engine output stays a lead: no attack vector, no steps, no promotion.

The fake CLI is a real executable that reproduces CodeQL's own contract (a
``version`` header, ``database create``, ``database analyze --output=``,
``pack download``); nothing here reaches the network.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from blackheart.engines.codeql import CodeQLAdapter, detect_codeql_language
from blackheart.engines.contract import EngineState, EngineUnavailable
from blackheart.toolchain.enforce import (
    CompatibilityError,
    no_authority,
    self_test_record,
)

_SARIF = {
    "version": "2.1.0",
    "runs": [{
        "tool": {"driver": {
            "name": "CodeQL",
            "rules": [{
                "id": "py/command-line-injection",
                "defaultConfiguration": {"level": "error"},
                "properties": {"precision": "high", "tags": ["security", "CWE-78"]},
            }],
        }},
        "results": [{
            "ruleId": "py/command-line-injection",
            "level": "error",
            "message": {"text": "User input reaches a shell command."},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "app.py"},
                "region": {"startLine": 6, "startColumn": 12},
            }}],
        }],
    }],
}


def _fake_codeql(tmp_path: Path, *, create_exit: int = 0,
                 analyze_output: dict | None = None,
                 first_analyze_missing_pack: bool = False) -> Path:
    """A CLI that behaves like CodeQL for the three subcommands we run."""
    sarif = _SARIF if analyze_output is None else analyze_output
    binary = tmp_path / "codeql"
    binary.write_text(f'''#!{os.environ.get("PYTHON", "/usr/bin/env python3")}
import json, pathlib, sys
args = sys.argv[1:]
log = pathlib.Path({str(tmp_path / "calls.log")!r})
with log.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")
if args[:1] == ["version"]:
    print("CodeQL command-line toolchain release 9.9.9.")
    print("Copyright (C) 2019-2026 GitHub, Inc.")
    raise SystemExit(0)
if args[:2] == ["database", "create"]:
    pathlib.Path(args[2]).mkdir(parents=True, exist_ok=True)
    pathlib.Path(args[2], "codeql-database.yml").write_text("name: test\\n")
    print("Successfully created database.")
    raise SystemExit({create_exit})
if args[:2] == ["pack", "download"]:
    pathlib.Path({str(tmp_path / "pack.downloaded")!r}).write_text("1")
    print("Installed " + args[2])
    raise SystemExit(0)
if args[:2] == ["database", "analyze"]:
    missing_pack = {first_analyze_missing_pack!r} and not pathlib.Path(
        {str(tmp_path / "pack.downloaded")!r}).exists()
    if missing_pack:
        print("Error: Query pack codeql/python-queries was not found; run "
              "`codeql pack download`", file=sys.stderr)
        raise SystemExit(2)
    out = [a for a in args if a.startswith("--output=")][0].split("=", 1)[1]
    pathlib.Path(out).write_text(json.dumps({json.dumps(sarif)}))
    print("Analysis complete.")
    raise SystemExit(0)
print("unexpected invocation: " + repr(args), file=sys.stderr)
raise SystemExit(64)
''', encoding="utf-8")
    binary.chmod(binary.stat().st_mode | stat.S_IXUSR)
    return binary


def _calls(tmp_path: Path, *, excluding_version: bool = False) -> list[list[str]]:
    """Every invocation the fake CLI saw (``version`` probes are not executions)."""
    log = tmp_path / "calls.log"
    if not log.is_file():
        return []
    calls = [json.loads(line) for line in log.read_text().splitlines() if line.strip()]
    if excluding_version:
        calls = [call for call in calls if call[:1] != ["version"]]
    return calls


def _target(tmp_path: Path, language: str = "python") -> Path:
    root = tmp_path / "target"
    root.mkdir(exist_ok=True)
    suffix = {"python": ".py", "javascript": ".js", "go": ".go", "cpp": ".cpp"}[language]
    (root / f"app{suffix}").write_text("value = 1\n")
    return root


def _adapter(tmp_path: Path, binary: Path) -> CodeQLAdapter:
    return CodeQLAdapter(tmp_path / "ws", config={"binary": str(binary)})


def test_the_licence_gate_runs_before_anything_is_extracted(tmp_path):
    """A private target is never extracted: the CLI licence decides first."""
    binary = _fake_codeql(tmp_path)
    adapter = _adapter(tmp_path, binary)
    result = adapter.execute_scan(str(_target(tmp_path)),
                                  compatibility=self_test_record(),
                                  repository="blackheart")
    assert result.metadata.state is EngineState.UNSUPPORTED
    assert "open-source" in result.metadata.note
    assert _calls(tmp_path, excluding_version=True) == [], \
        "no command may run without a licence declaration"


def test_a_declared_open_source_target_is_extracted_and_analysed(tmp_path):
    """The two-process run: create, then analyse, both recorded."""
    binary = _fake_codeql(tmp_path)
    adapter = _adapter(tmp_path, binary)
    result = adapter.execute_scan(str(_target(tmp_path)),
                                  compatibility=self_test_record(),
                                  repository="blackheart", license="open-source",
                                  language="python")
    assert result.metadata.state is EngineState.COMPLETED, result.metadata.note
    calls = _calls(tmp_path, excluding_version=True)
    assert calls[0][:2] == ["database", "create"]
    assert calls[1][:2] == ["database", "analyze"]
    assert "--quiet" in calls[0]
    recorded = [cmd[1:3] for cmd in result.metadata.commands]
    assert recorded == [["database", "create"], ["database", "analyze"]]
    assert result.metadata.to_dict()["commands"][1][1:3] == ["database", "analyze"]


def test_results_are_normalized_as_leads_and_never_promoted(tmp_path):
    binary = _fake_codeql(tmp_path)
    adapter = _adapter(tmp_path, binary)
    result = adapter.execute_scan(str(_target(tmp_path)),
                                  compatibility=self_test_record(),
                                  repository="blackheart", license="open-source",
                                  language="python")
    findings = adapter.normalize_findings(result)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.category == "command-injection"
    assert finding.cwe == "CWE-78"
    assert finding.severity == "high", "an error-level rule normalises to high"
    assert finding.source_location == "app.py:6"
    assert finding.source_engine == "codeql"
    assert finding.attack_vector == "" and finding.exploit_steps == []
    assert finding.reproduction == ""
    assert finding.to_dict()["reproduction_status"] == "not_attempted"


def test_a_missing_query_pack_is_downloaded_and_the_analysis_retried(tmp_path):
    """A fresh host has the CLI and no packs; CodeQL's own remedy is run."""
    binary = _fake_codeql(tmp_path, first_analyze_missing_pack=True)
    adapter = _adapter(tmp_path, binary)
    result = adapter.execute_scan(str(_target(tmp_path)),
                                  compatibility=self_test_record(),
                                  repository="blackheart", license="open-source",
                                  language="python")
    assert result.metadata.state is EngineState.COMPLETED, result.metadata.note
    verbs = [call[:2] for call in _calls(tmp_path, excluding_version=True)]
    assert ["pack", "download"] in verbs
    assert "pack download exited 0" in result.metadata.note
    assert any(cmd[1:3] == ["pack", "download"] for cmd in result.metadata.commands)


def test_a_failed_database_create_is_reported_with_the_tool_s_own_words(tmp_path):
    binary = _fake_codeql(tmp_path, create_exit=3)
    adapter = _adapter(tmp_path, binary)
    result = adapter.execute_scan(str(_target(tmp_path)),
                                  compatibility=self_test_record(),
                                  repository="blackheart", license="open-source",
                                  language="python")
    assert result.metadata.state is EngineState.FAILED
    assert "database create exited 3" in result.metadata.note
    assert [call[:2] for call in _calls(tmp_path, excluding_version=True)] == \
        [["database", "create"]], "a failed extraction must not be analysed"


def test_a_compiled_language_without_a_build_is_partial_not_completed(tmp_path):
    """``--build-mode=none`` is a declared under-approximation, not a clean run."""
    binary = _fake_codeql(tmp_path)
    adapter = _adapter(tmp_path, binary)
    result = adapter.execute_scan(str(_target(tmp_path, "go")),
                                  compatibility=self_test_record(),
                                  repository="blackheart", license="open-source",
                                  language="go")
    assert result.metadata.state is EngineState.PARTIAL
    assert "--build-mode=none" in _calls(tmp_path, excluding_version=True)[0]
    assert "incomplete" in result.metadata.note


def test_an_unsupported_language_is_named_and_nothing_runs(tmp_path):
    binary = _fake_codeql(tmp_path)
    adapter = _adapter(tmp_path, binary)
    root = tmp_path / "sol"
    root.mkdir()
    (root / "A.sol").write_text("contract A {}\n")
    result = adapter.execute_scan(str(root), compatibility=self_test_record(),
                                  repository="blackheart", license="open-source")
    assert result.metadata.state is EngineState.UNSUPPORTED
    assert "no CodeQL-supported language" in result.metadata.note
    assert _calls(tmp_path, excluding_version=True) == []


def test_a_missing_cli_is_an_honest_unavailable_with_the_licence_remedy(
        tmp_path, monkeypatch):
    # Simulate absence at the resolver, as every other test here does: patching
    # PATH would only hide a binary this adapter resolves from its own bin dirs.
    monkeypatch.setattr(CodeQLAdapter, "paths", lambda self: None)
    adapter = CodeQLAdapter(tmp_path / "ws")
    with pytest.raises(EngineUnavailable) as exc:
        adapter.execute_scan(str(_target(tmp_path)),
                             compatibility=self_test_record(),
                             repository="blackheart", license="open-source")
    assert "codeql-cli-binaries" in str(exc.value)
    health = adapter.verify_health()
    assert health.state is EngineState.MISSING
    assert "licence" in health.detail and "never installs" in health.detail


def test_the_compatibility_gate_still_guards_the_two_process_run(tmp_path):
    binary = _fake_codeql(tmp_path)
    adapter = _adapter(tmp_path, binary)
    with no_authority(), pytest.raises(CompatibilityError):
        adapter.execute_scan(str(_target(tmp_path)), license="open-source",
                             language="python")
    assert _calls(tmp_path, excluding_version=True) == [], \
        "a gated run touches no tool"


def test_the_language_is_detected_from_the_tree_and_vendored_code_is_ignored(tmp_path):
    root = tmp_path / "mixed"
    (root / "src").mkdir(parents=True)
    (root / "node_modules" / "dep").mkdir(parents=True)
    (root / "src" / "a.ts").write_text("export const a = 1\n")
    (root / "src" / "b.ts").write_text("export const b = 1\n")
    for index in range(5):
        (root / "node_modules" / "dep" / f"m{index}.py").write_text("x = 1\n")
    assert detect_codeql_language(root) == "javascript"
    assert detect_codeql_language(root / "src" / "a.ts") == "javascript"
    empty = tmp_path / "empty"
    empty.mkdir()
    assert detect_codeql_language(empty) is None


def test_a_clean_report_is_no_findings_not_safety(tmp_path):
    """Zero results still has to say what it evaluated."""
    empty = {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "CodeQL", "rules": [
            {"id": "py/command-line-injection"}]}},
        "results": [],
    }]}
    binary = _fake_codeql(tmp_path, analyze_output=empty)
    adapter = _adapter(tmp_path, binary)
    result = adapter.execute_scan(str(_target(tmp_path)),
                                  compatibility=self_test_record(),
                                  repository="blackheart", license="open-source",
                                  language="python")
    assert result.metadata.state is EngineState.COMPLETED
    assert adapter.normalize_findings(result) == []
    assert "language python" in result.metadata.note


# --------------------------------------------------------------------------- #
# Orchestrator integration: routing by target type, and evidence that stays a
# lead. The orchestrator owns coordination, never authorization or promotion.
# --------------------------------------------------------------------------- #
def test_the_orchestrator_routes_codeql_only_to_a_language_it_can_read(tmp_path):
    from blackheart.engines.orchestrator import EngineOrchestrator
    from blackheart.engines.semgrep import SemgrepAdapter

    codeql = _adapter(tmp_path, _fake_codeql(tmp_path))
    semgrep = SemgrepAdapter(tmp_path / "ws2", config={"binary": str(tmp_path / "nope")})
    selection = EngineOrchestrator.select([codeql, semgrep],
                                          target_types=("python-project",))
    assert codeql in selection.selected
    offered = EngineOrchestrator.select([codeql, semgrep],
                                        target_types=("solidity-project",))
    # Semgrep reads any source tree; CodeQL does not read Solidity, and says so.
    assert codeql not in offered.selected
    reasons = {row.engine: row.reason for row in offered.skipped}
    assert "codeql" in reasons and "target types" in reasons["codeql"]


def test_an_orchestrated_codeql_run_is_coordinated_but_never_confirmed(tmp_path):
    from blackheart.engines.orchestrator import EngineOrchestrator

    adapter = _adapter(tmp_path, _fake_codeql(tmp_path))
    adapter.config.update({"license": "open-source", "language": "python"})
    orchestrator = EngineOrchestrator(tmp_path / "ws", adapters=[adapter])
    # The suite's repository self-test authority is inherited by the dispatch and
    # by the adapter's own gate: a nested run can narrow an authority, never widen
    # one, so no new record is introduced here.
    result = orchestrator.run(str(_target(tmp_path)))
    assert result.engines and result.engines[0].engine == "codeql"
    assert result.candidates, result.notes
    for cluster in result.clusters:
        # A static query result can never be CONFIRMED on its own.
        assert cluster.disposition != "CONFIRMED"
        assert cluster.disposition == "NEEDS_MORE_EVIDENCE"


def test_the_target_root_is_where_vendored_trees_are_skipped(tmp_path):
    """A nested `lib/` is the project's own module; only a root one is vendored.

    Skipping `lib` at every depth would hide shipped code from language
    detection (and from the analysis), which is a silent narrowing of the
    surface. Foundry's `lib/`, npm's `node_modules/` and a vendored SDK at the
    root are dependencies and are excluded.
    """
    from blackheart.engines.codeql import detect_codeql_language

    tree = tmp_path / "tree"
    (tree / "lib" / "forge-std").mkdir(parents=True)
    (tree / "lib" / "forge-std" / "Test.sol").write_text("contract Test {}")
    (tree / "src").mkdir()
    (tree / "src" / "lib").mkdir()
    (tree / "src" / "lib" / "math.py").write_text("x = 1\n")
    assert detect_codeql_language(tree) == "python"

    vendored = tmp_path / "vendored"
    (vendored / "dependencies").mkdir(parents=True)
    (vendored / "dependencies" / "helper.py").write_text("x = 1\n")
    assert detect_codeql_language(vendored) is None
