"""The non-Solidity scanners are registered, honest, and directory-safe.

Each entry is either runnable with a verified CLI shape or explicitly manual;
none is given a guessed command line. A run yields leads, never a finding.
"""

from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace

from blackheart.engines import external
from blackheart.engines.external import EXTERNAL_TOOLS, doctor, run_external
from blackheart.toolchain.enforce import self_test_record
from blackheart.tools import DEFAULT_TOOLCHAIN, LANGUAGE_TOOLCHAIN, LIVE_TOOLCHAIN, RUST_TOOLCHAIN

NEW = {"cppcheck", "clang-tidy", "bandit", "pip-audit", "njsscan", "retire"}


def _installed(monkeypatch):
    monkeypatch.setattr(external, "resolve_tool",
                        lambda name: SimpleNamespace(binary=f"/x/{name}"))


def _runner(stdout: str, returncode: int = 0):
    return lambda cmd, cwd, timeout: subprocess.CompletedProcess(cmd, returncode, stdout, "")


def test_every_new_tool_is_registered_and_honest():
    assert NEW <= set(EXTERNAL_TOOLS)
    for name in NEW:
        tool = EXTERNAL_TOOLS[name]
        assert tool.docs and tool.gap and tool.license
        if tool.runnable:
            assert tool.command and tool.format in ("sarif", "json", "text")
        else:
            assert tool.manual


def test_cppcheck_is_runnable_on_a_directory(monkeypatch):
    _installed(monkeypatch)
    out = run_external("cppcheck", "src/", compatibility=self_test_record(),
                       repository="blackheart",
                       runner=_runner("src/a.c:1:1: warning: example"))
    assert out.status == "COMPLETED"
    assert out.leads and out.leads[0]["line"].startswith("src/a.c")


def test_bandit_json_becomes_leads(monkeypatch):
    _installed(monkeypatch)
    payload = json.dumps({"results": [{"test_id": "B101", "filename": "a.py"}]})
    out = run_external("bandit", "pkg/", compatibility=self_test_record(),
                       repository="blackheart", runner=_runner(payload))
    assert out.status == "COMPLETED"
    assert out.leads == [{"test_id": "B101", "filename": "a.py"}]


def test_njsscan_sarif_becomes_leads(monkeypatch):
    _installed(monkeypatch)
    payload = json.dumps({"runs": [{"results": [{
        "ruleId": "nodejs.express", "level": "warning",
        "message": {"text": "x"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "app.js"}, "region": {"startLine": 3}}}],
    }]}]})
    out = run_external("njsscan", "web/", compatibility=self_test_record(),
                       repository="blackheart", runner=_runner(payload))
    assert out.status == "COMPLETED"
    assert out.leads[0]["path"] == "app.js" and out.leads[0]["line"] == 3


def test_doctor_lists_the_new_scanners():
    names = {row["name"] for row in doctor()}
    assert NEW <= names


def test_toolchain_specs_are_unique_across_lists():
    names = [s.name for s in
             list(DEFAULT_TOOLCHAIN) + list(LIVE_TOOLCHAIN)
             + list(RUST_TOOLCHAIN) + list(LANGUAGE_TOOLCHAIN)]
    assert len(names) == len(set(names))
    assert NEW <= set(names)
