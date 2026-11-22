"""Source compilation is real, fail-closed, and picks the matching runtime."""

from __future__ import annotations

import json
import subprocess

from blackheart.ingest import solc as solc_mod
from blackheart.ingest.solc import compile_sources, recompile_runtime

PAYLOAD = {
    "contracts": {
        "src/Vault.sol:Vault": {
            "abi": "[]",
            "bin": "6001",
            "bin-runtime": "6002",
        },
        "src/Other.sol:Other": {
            "abi": "[]",
            "bin": "6003",
            "bin-runtime": "6004",
        },
    }
}


def test_compile_sources_reads_runtime_bytecode(monkeypatch):
    monkeypatch.setattr(solc_mod, "find_compiler", lambda: ("solc", "/usr/bin/solc"))

    def runner(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 0, json.dumps(PAYLOAD), "")

    outcome = compile_sources({"Vault.sol": "contract Vault {}"}, runner=runner)
    assert outcome.ok
    assert outcome.tool == "solc"
    assert outcome.runtimes()["Vault"] == b"\x60\x02"
    assert outcome.runtimes()["Other"] == b"\x60\x04"


def test_no_compiler_is_a_named_gap_not_a_clean_build(monkeypatch):
    monkeypatch.setattr(solc_mod, "find_compiler", lambda: None)
    outcome = compile_sources({"Vault.sol": "contract Vault {}"})
    assert outcome.status == "NO_COMPILER"
    assert not outcome.ok


def test_a_failed_build_is_incomplete(monkeypatch):
    monkeypatch.setattr(solc_mod, "find_compiler", lambda: ("solc", "/usr/bin/solc"))

    def runner(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, "not json", "boom")

    outcome = compile_sources({"Vault.sol": "contract Vault {}"}, runner=runner)
    assert outcome.status == "INCOMPLETE"
    assert not outcome.ok


def test_recompile_runtime_prefers_the_exact_match(monkeypatch):
    monkeypatch.setattr(solc_mod, "find_compiler", lambda: ("solc", "/usr/bin/solc"))

    def runner(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 0, json.dumps(PAYLOAD), "")

    assert recompile_runtime({"Vault.sol": "contract Vault {}"}, "", b"\x60\x04",
                             runner=runner) == b"\x60\x04"


def test_recompile_runtime_reports_no_artifact(monkeypatch):
    monkeypatch.setattr(solc_mod, "find_compiler", lambda: ("solc", "/usr/bin/solc"))

    def runner(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, "", "boom")

    try:
        recompile_runtime({"Vault.sol": "contract Vault {}"}, "", b"\x60\x02",
                          runner=runner)
    except RuntimeError as exc:
        assert "parseable" in str(exc) or "failed" in str(exc)
    else:
        raise AssertionError("a failed build must not return runtime bytecode")


def test_an_explicit_compiler_path_is_used_not_replaced_by_autodetection(tmp_path):
    import json
    import subprocess
    from blackheart.ingest.solc import compile_sources

    compiler = tmp_path / "solc"
    compiler.write_text("#!/bin/sh\n", encoding="utf-8")
    seen = {}

    def runner(cmd, **kwargs):
        seen["cmd"] = cmd
        payload = {"contracts": {"src/A.sol:A": {
            "abi": [], "bin": "6000", "bin-runtime": "6001"}}}
        return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")

    result = compile_sources({"A.sol": "contract A {}"}, compiler=str(compiler),
                             runner=runner)
    assert result.status == "OK"
    assert seen["cmd"][0] == str(compiler)


def test_a_sourcify_version_string_uses_an_installed_compiler(monkeypatch, tmp_path):
    import json
    import subprocess
    from blackheart.ingest import solc as solc_mod

    monkeypatch.setattr(solc_mod, "find_compiler",
                        lambda: ("forge", "/fake/forge"))
    seen = {}

    def runner(cmd, **kwargs):
        seen["cmd"] = cmd
        payload = {"src/A.sol:A": {
            "abi": [], "bytecode": {"object": "0x6000"},
            "deployedBytecode": {"object": "0x6001"}}}
        return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")

    result = solc_mod.compile_sources({"A.sol": "contract A {}"},
                                      compiler="0.8.20+commit.a1b79de6",
                                      runner=runner)
    assert result.status == "OK"
    assert seen["cmd"][0] == "/fake/forge"
