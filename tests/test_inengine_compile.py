"""The engine compiles Solidity itself: no Foundry project, no human.

B1 of the closure mission. The compiler is a pinned tool resolved by
``resolve_tool``; the in-engine path is ``solc --standard-json``, which returns
ABI, creation/runtime bytecode, storage layout and the source-unit AST together.
These tests run against a real solc when one is installed and are skipped (not
passed) when it is not -- a missing compiler is a named gap, never a clean build.
"""

from __future__ import annotations

import os
import shutil

import pytest

from blackheart.engines.solidity import base as engine_base
from blackheart.ingest.compile import (
    CompileOutcome,
    compile_project,
    find_compiler,
    models_from_compiled,
    parse_solc_standard_json,
    standard_json_input,
)
from blackheart.ingest.solc import compile_sources
from blackheart.toolchain.enforce import self_test_record

VAULT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    struct Entry { uint256 amount; address owner; }
    mapping(address => Entry) public entries;
    uint256 public total;

    function deposit() external payable {
        entries[msg.sender].amount += msg.value;
        entries[msg.sender].owner = msg.sender;
        total += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(entries[msg.sender].amount >= amount, "balance");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send");
        entries[msg.sender].amount -= amount;
        total -= amount;
    }
}
"""


def _real_solc() -> str:
    found = find_compiler()
    if found is None or found[0] != "solc":
        return ""
    path = found[1]
    if path and os.path.isfile(path):
        return path
    return shutil.which(path) or ""


@pytest.fixture()
def no_forge(monkeypatch):
    """Simulate a host with solc but no forge, and prove the compile still runs."""
    real = engine_base.resolve_tool

    def only_solc(tool, **kwargs):
        if tool == "forge":
            return None
        return real(tool, **kwargs)

    monkeypatch.setattr(engine_base, "resolve_tool", only_solc)


def test_a_fixture_tree_compiles_to_ast_and_bytecode_without_forge(no_forge):
    solc = _real_solc()
    if not solc:
        pytest.skip("no standalone solc installed; the compile path is a named gap")
    outcome = compile_sources({"src/Vault.sol": VAULT}, entry_files=["src/Vault.sol"])
    assert outcome.status == "OK", outcome.reason
    assert outcome.tool == "solc"
    artifact = outcome.artifacts["Vault"]
    assert artifact.ast, "the standard-JSON compile must carry the source AST"
    assert artifact.ast.get("nodeType") == "SourceUnit"
    assert artifact.runtime_bytecode, "a bound model needs the deployed runtime"
    assert len(artifact.storage_layout.get("storage") or []) == 2
    # The surface becomes a model, not just an ABI: both entry points are read.
    models = models_from_compiled(CompileOutcome("solc", "OK", artifacts=outcome.artifacts))
    assert {op.name for op in models["Vault"].operations} == {"deposit", "withdraw"}


def test_the_path_based_project_compile_uses_the_same_engine(tmp_path, no_forge):
    solc = _real_solc()
    if not solc:
        pytest.skip("no standalone solc installed")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text(VAULT, encoding="utf-8")
    outcome = compile_project(tmp_path, compatibility=self_test_record(),
                              target_component="vault", repository="blackheart")
    assert outcome.status == "OK", outcome.reason
    assert outcome.tool == "solc"
    assert outcome.artifacts["Vault"].ast
    assert outcome.artifacts["Vault"].runtime_bytecode


def test_a_missing_compiler_is_blocked_never_silent(monkeypatch):
    from blackheart.ingest import solc as solc_mod

    monkeypatch.setattr(engine_base, "resolve_tool", lambda tool, **kwargs: None)
    monkeypatch.setattr(engine_base, "_versioned_solc", lambda tool: None)
    monkeypatch.setattr(solc_mod, "_solc_dirs", lambda: [])
    assert find_compiler() is None
    outcome = compile_sources({"src/Vault.sol": VAULT}, entry_files=["src/Vault.sol"])
    assert outcome.status == "NO_COMPILER"
    assert not outcome.ok
    assert "compiler" in outcome.reason.lower()


def test_standard_json_input_requests_the_ast_and_runtime():
    payload = standard_json_input({"src/A.sol": "contract A {}"})
    selection = payload["settings"]["outputSelection"]["*"]
    assert selection[""] == ["ast"]
    assert "evm.deployedBytecode.object" in selection["*"]


def test_standard_json_parser_attaches_ast_and_layout():
    payload = {
        "sources": {"src/A.sol": {"ast": {"nodeType": "SourceUnit", "nodes": []}}},
        "contracts": {"src/A.sol": {"A": {
            "abi": [{"type": "function", "name": "f", "inputs": [], "outputs": []}],
            "evm": {
                "bytecode": {"object": "0x6001"},
                "deployedBytecode": {"object": "0x6002"},
            },
            "storageLayout": {"storage": [{"label": "x"}]},
        }}},
    }
    artifacts = parse_solc_standard_json(payload)
    assert artifacts["A"].ast["nodeType"] == "SourceUnit"
    assert artifacts["A"].runtime_bytecode == "0x6002"
    assert artifacts["A"].storage_layout["storage"][0]["label"] == "x"


def test_a_bare_solc_binary_reports_its_version(tmp_path):
    # A package install (``/usr/local/bin/solc``) has no version in its name;
    # reading (0,0,0) drops ``storageLayout`` from the standard-JSON request.
    from blackheart.ingest.solc import _solc_version

    fake = tmp_path / "solc"
    fake.write_text("#!/bin/sh\necho 'Version: 0.8.26+commit.8a97fa7a.Linux.g++'\n")
    fake.chmod(0o755)
    assert _solc_version(fake) == (0, 8, 26)
