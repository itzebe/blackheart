"""Compilation must be fail-closed and its parsers must not invent artifacts.

A build failure is not a clean build, and a blocked run must never invoke the
compiler. These tests pin the gate, the two output parsers, and the model bridge,
without requiring a compiler to be installed.
"""

from __future__ import annotations

import re

import subprocess
from pathlib import Path

import pytest

from blackheart.ingest import compile as compile_mod
from blackheart.ingest.compile import (
    CompileOutcome,
    compile_project,
    models_from_compiled,
    parse_forge_artifacts,
    parse_solc_combined_json,
)
from blackheart.toolchain.enforce import self_test_record

FORGE_PAYLOAD = {
    "src/Token.sol:Token": {
        "abi": [
            {"type": "function", "name": "mint", "stateMutability": "nonpayable",
             "inputs": [{"name": "to", "type": "address"},
                        {"name": "amount", "type": "uint256"}], "outputs": []},
        ],
        "bytecode": {"object": "0x6001"},
    },
    "src/Token.sol:IERC20": {"abi": [], "bytecode": {"object": "0x"}},
}

SOLC_PAYLOAD = {
    "contracts": {
        "src/Token.sol:Token": {
            "abi": '[{"type":"function","name":"mint","stateMutability":"nonpayable",'
                   '"inputs":[],"outputs":[]}]',
            "bin": "6001",
        }
    }
}


def test_parse_forge_artifacts_reads_mapping_shape():
    artifacts = parse_forge_artifacts(FORGE_PAYLOAD)
    assert set(artifacts) == {"Token", "IERC20"}
    assert artifacts["Token"].abi[0]["name"] == "mint"
    assert artifacts["Token"].bytecode == "0x6001"


def test_parse_forge_artifacts_reads_the_standard_json_bytecode_shape():
    payload = {"contracts": {"WETH9.sol": {"WETH9": {
        "abi": [],
        "evm": {
            "bytecode": {"object": "0x6001"},
            "deployedBytecode": {"object": "0x6002"},
        },
    }}}}
    artifacts = parse_forge_artifacts(payload)
    assert artifacts["WETH9"].bytecode == "0x6001"
    assert artifacts["WETH9"].runtime_bytecode == "0x6002"


def test_parse_forge_artifacts_reads_list_shape():
    artifacts = parse_forge_artifacts([{"contractName": "Foo", "abi": [], "bytecode": "0x"}])
    assert set(artifacts) == {"Foo"}


def test_parse_solc_combined_json_decodes_string_abi():
    artifacts = parse_solc_combined_json(SOLC_PAYLOAD)
    assert set(artifacts) == {"Token"}
    assert artifacts["Token"].abi[0]["name"] == "mint"


def test_compile_without_a_record_is_blocked_and_invokes_nothing(monkeypatch):
    calls = []
    monkeypatch.setattr(compile_mod.subprocess, "run",
                        lambda *a, **k: calls.append(a) or (_ for _ in ()).throw(AssertionError))
    outcome = compile_project(".", compatibility=None, target_component="x",
                              repository="blackheart")
    assert outcome.status == "BLOCKED"
    assert calls == []


def test_compile_without_a_compiler_is_blocked(monkeypatch):
    monkeypatch.setattr(compile_mod, "find_compiler", lambda: None)
    outcome = compile_project(".", compatibility=self_test_record(),
                              target_component="x", repository="blackheart")
    assert outcome.status == "BLOCKED"
    assert "compiler" in outcome.reason


def test_compile_parses_a_successful_forge_build(monkeypatch, tmp_path):
    monkeypatch.setattr(compile_mod, "find_compiler", lambda: ("forge", "/usr/bin/forge"))

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 0, stdout=__import__("json").dumps(FORGE_PAYLOAD),
                                           stderr="")

    monkeypatch.setattr(compile_mod.subprocess, "run", fake_run)
    outcome = compile_project(tmp_path, compatibility=self_test_record(),
                              target_component="x", repository="blackheart")
    assert outcome.status == "OK"
    assert outcome.tool == "forge"
    assert "Token" in outcome.artifacts


def test_a_compiler_that_produces_nothing_is_incomplete_not_clean(monkeypatch, tmp_path):
    monkeypatch.setattr(compile_mod, "find_compiler", lambda: ("forge", "/usr/bin/forge"))

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, stdout="not json", stderr="boom")

    monkeypatch.setattr(compile_mod.subprocess, "run", fake_run)
    outcome = compile_project(tmp_path, compatibility=self_test_record(),
                              target_component="x", repository="blackheart")
    assert outcome.status == "INCOMPLETE"
    assert not outcome.ok


def test_models_from_compiled_builds_a_model_per_contract():
    outcome = CompileOutcome(
        "forge", "OK", artifacts=parse_forge_artifacts(FORGE_PAYLOAD))
    models = models_from_compiled(outcome)
    assert set(models) == {"Token", "IERC20"}
    assert {o.name for o in models["Token"].operations} == {"mint"}


def test_find_compiler_returns_the_resolved_binary(monkeypatch):
    from blackheart.engines.solidity import base

    class Paths:
        binary = "/opt/foundry/bin/forge"

    monkeypatch.setattr(base, "resolve_tool",
                        lambda tool: Paths() if tool == "forge" else None)
    assert compile_mod.find_compiler() == ("forge", "/opt/foundry/bin/forge")


def test_parse_forge_artifacts_attaches_the_standard_json_source_ast():
    # Foundry 1.10 emits the compiler's standard JSON: the AST lives on the
    # source unit, while the ABI lives under contracts[path][name][*].contract.
    payload = {
        "sources": {
            "src/Token.sol": [
                {"source_file": {"ast": {"nodeType": "SourceUnit", "nodes": []}}},
            ],
        },
        "contracts": {
            "src/Token.sol": {
                "Token": [{"contract": {
                    "abi": [{"type": "function", "name": "mint",
                             "inputs": [], "outputs": [],
                             "stateMutability": "nonpayable"}],
                    "bytecode": {"object": "0x6001"},
                }}],
            },
        },
    }
    artifacts = parse_forge_artifacts(payload)
    assert set(artifacts) == {"Token"}
    assert artifacts["Token"].abi[0]["name"] == "mint"
    assert artifacts["Token"].ast["nodeType"] == "SourceUnit"


def test_recompile_runtime_threads_include_paths_and_remappings(monkeypatch):
    """A verified bundle with external imports needs its include roots passed on."""
    from blackheart.ingest import solc as solc_mod

    seen = {}

    class Outcome:
        ok = False
        status = "INCOMPLETE"
        reason = "no artifacts"

    def fake_compile(files, **kwargs):
        seen.update(kwargs)
        return Outcome()

    monkeypatch.setattr(solc_mod, "compile_sources", fake_compile)
    try:
        solc_mod.recompile_runtime({"A.sol": "contract A {}"}, "solc", b"\x01",
                                   include_paths=["/tmp/oz/node_modules"],
                                   remappings=["@openzeppelin/=/tmp/oz/node_modules/@openzeppelin/"])
    except RuntimeError:
        pass
    assert seen["include_paths"] == ["/tmp/oz/node_modules"]
    assert seen["remappings"] == ["@openzeppelin/=/tmp/oz/node_modules/@openzeppelin/"]


def test_recompile_runtime_threads_optimizer_settings(monkeypatch):
    """An optimized deployment must be recompiled with the same optimizer settings."""
    from blackheart.ingest import solc as solc_mod

    seen = {}

    class Outcome:
        ok = False
        status = "INCOMPLETE"
        reason = "no artifacts"

    def fake_compile(files, **kwargs):
        seen.update(kwargs)
        return Outcome()

    monkeypatch.setattr(solc_mod, "compile_sources", fake_compile)
    try:
        solc_mod.recompile_runtime({"A.sol": "contract A {}"}, "solc", b"\x01",
                                   optimizer=True, optimizer_runs=200, evm_version="paris")
    except RuntimeError:
        pass
    assert seen["optimizer"] is True
    assert seen["optimizer_runs"] == 200
    assert seen["evm_version"] == "paris"


# --------------------------------------------------------------------------- #
# The in-engine compile: a real fixture tree, a real compiler, no Foundry.
# --------------------------------------------------------------------------- #

FIXTURE = Path(__file__).parent / "fixtures" / "solvency"


def _solc_present() -> bool:
    from blackheart.engines.solidity.base import resolve_tool

    return resolve_tool("solc") is not None


@pytest.mark.skipif(not _solc_present(), reason="no solc on this host")
def test_a_fixture_tree_compiles_with_solc_and_no_forge(monkeypatch):
    """B1: bytecode and AST from the in-engine standard-JSON compile.

    ``forge`` is hidden from the resolver, so this can only pass through solc.
    A host that has no Foundry at all -- the common case -- must still get a
    compiled, bound model.
    """
    from blackheart.engines.solidity import base

    real = base.resolve_tool
    monkeypatch.setattr(base, "resolve_tool",
                        lambda tool: None if tool == "forge" else real(tool))

    outcome = compile_project(FIXTURE, compatibility=self_test_record(),
                              target_component="*", repository="blackheart")
    assert outcome.status == "OK", outcome.reason
    assert outcome.tool == "solc", "the compile fell back to a framework"
    bank = outcome.artifacts["VulnerableBank"]
    assert bank.abi, "no ABI"
    assert bank.runtime_bytecode, "no runtime bytecode"
    assert bank.ast, "no source-unit AST"
    assert bank.storage_layout.get("storage"), "no storage layout"

    models = models_from_compiled(outcome)
    assert {"VulnerableBank", "SafeBank", "SolvencyToken"} <= set(models)


@pytest.mark.skipif(not _solc_present(), reason="no solc on this host")
def test_the_compiled_runtime_binds_to_its_own_source(monkeypatch):
    """The model is bound: the compiled runtime is the deployed runtime's identity."""
    from blackheart.engines.solidity import base
    from blackheart.ingest.equivalence import check_equivalence
    from blackheart.ingest.verified import bind_runtime

    real = base.resolve_tool
    monkeypatch.setattr(base, "resolve_tool",
                        lambda tool: None if tool == "forge" else real(tool))

    outcome = compile_project(FIXTURE, compatibility=self_test_record(),
                              target_component="*", repository="blackheart")
    assert outcome.status == "OK", outcome.reason
    raw = outcome.artifacts["VulnerableBank"].runtime_bytecode
    runtime = bytes.fromhex(raw[2:] if raw.startswith(("0x", "0X")) else raw)
    assert bind_runtime(runtime, runtime).status == "EXACT"

    files = {path.name: path.read_text(encoding="utf-8")
             for path in sorted(FIXTURE.glob("*.sol"))}
    report = check_equivalence(files, runtime, compiler="solc")
    # The recompile writes its sources to a scratch path, so the CBOR trailer
    # differs while the code does not: a tail-only binding, never "equivalent".
    assert report.status in ("EQUIVALENT", "METADATA_ONLY"), report.detail
    assert report.binding.get("status") in ("EXACT", "METADATA_ONLY")
    assert report.source_selectors, "no selector evidence"
    assert not report.missing_in_deployment, report.missing_in_deployment


def test_no_compiler_at_all_is_blocked_and_names_the_reason(monkeypatch):
    """A host with neither solc nor forge is BLOCKED, never a silent empty model."""
    monkeypatch.setattr(compile_mod, "find_compiler", lambda: None)
    outcome = compile_project(FIXTURE, compatibility=self_test_record(),
                              target_component="*", repository="blackheart")
    assert outcome.status == "BLOCKED"
    assert "no Solidity compiler" in outcome.reason
    assert outcome.artifacts == {}


def test_standard_json_keeps_remappings_out_of_argv():
    """solc refuses ``--remappings`` with ``--standard-json``.

    Passing them on the command line failed every project that declared one
    ("Import remappings are not accepted on the command line in Standard JSON
    mode"), which forced the lexer; they belong in the settings block only.
    """
    import json

    from blackheart.ingest.compile import compile_standard_json

    seen = {}

    class _Done:
        returncode = 0
        stdout = '{"contracts": {}, "sources": {}}'
        stderr = ""

    def runner(cmd, **kwargs):
        seen["cmd"] = list(cmd)
        seen["input"] = kwargs.get("input")
        return _Done()

    compile_standard_json({"A.sol": "contract A {}"}, "solc",
                          remappings=["@pkg/=/deps/pkg/"], runner=runner)

    assert "--remappings" not in seen["cmd"]
    assert not any("@pkg/" in arg for arg in seen["cmd"])
    assert json.loads(seen["input"])["settings"]["remappings"] == ["@pkg/=/deps/pkg/"]


def test_dependency_closure_is_inlined_by_the_name_its_import_writes(tmp_path):
    """A dependency is reached through its own import spec, not a path search.

    The standard-JSON reader reported a present dependency "not found" for a
    ``lib``/``node_modules`` layout, so the closure is inlined under the spec and
    a relative import inside the dependency resolves next to it on disk.
    """
    from blackheart.ingest.solc import _inline_dependency_sources

    pkg = tmp_path / "deps" / "pkg"
    pkg.mkdir(parents=True)
    (pkg / "B.sol").write_text('import "./C.sol";\ncontract B {}')
    (pkg / "C.sol").write_text('contract C {}\n')
    sources = {"src/A.sol": 'import "@pkg/B.sol";\ncontract A {}'}
    origins = {"src/A.sol": tmp_path / "src" / "A.sol"}

    out, inlined = _inline_dependency_sources(
        dict(sources), remap_pairs=[f"@pkg/={pkg}/"], roots=[str(tmp_path)],
        origins=origins)

    assert "@pkg/B.sol" in out and "@pkg/C.sol" in out
    assert out["@pkg/C.sol"].startswith("contract C")
    assert inlined == 2


def test_a_tree_is_given_a_compiler_its_own_pragma_accepts(tmp_path):
    """An external engine must not compile a 0.5 tree with a pinned 0.8 binary.

    ``compiler_for_tree`` may return nothing (no satisfying compiler on this
    host); it must never return a binary that does not satisfy the pragma.
    """
    from blackheart.ingest.solc import compiler_for_tree, find_solc
    import subprocess

    (tmp_path / "Vault.sol").write_text(
        "pragma solidity ^0.8.0;\ncontract Vault {}\n", encoding="utf-8")
    resolved = compiler_for_tree(tmp_path)
    if not resolved:
        return  # nothing installed that satisfies the pragma: an honest ""
    out = subprocess.run([resolved, "--version"], capture_output=True, text=True)
    version = re.search(r"(\d+)\.(\d+)\.(\d+)", out.stdout or out.stderr)
    assert version, out.stdout + out.stderr
    assert version.group(1, 2) == ("0", "8"), version.group(0)
    assert find_solc()


def test_a_vendored_foundry_tree_keeps_its_own_remappings(tmp_path):
    """A vendored tree (``src = "vendor/src"``, ``libs = ["vendor/lib"]``) declares
    its remappings inside the vendored root, not beside the outer foundry.toml.
    Reading only the root and its parents missed them, so every ``@scope/pkg/...``
    import in the vendored source stayed unresolved and the tree fell to the lexer.
    """
    from blackheart.ingest.solc import discover_compile_inputs

    (tmp_path / "foundry.toml").write_text(
        '[profile.default]\nsrc = "vendor/src"\nlibs = ["vendor/lib"]\n', encoding="utf-8")
    vendor = tmp_path / "vendor"
    (vendor / "src").mkdir(parents=True)
    (vendor / "lib" / "aave").mkdir(parents=True)
    (vendor / "remappings.txt").write_text(
        "@aave/=lib/aave/\n@stale/=lib/missing/\n", encoding="utf-8")

    _include, remappings, _libs = discover_compile_inputs(tmp_path)

    aave = [r for r in remappings if r.startswith("@aave/=")]
    assert aave, remappings
    assert aave[0].split("=", 1)[1].rstrip("/") == str((vendor / "lib" / "aave").resolve())
    # A remapping whose target does not exist resolves nothing, so it is dropped
    # rather than allowed to shadow a dependency installed elsewhere.
    assert not any(r.startswith("@stale/=") for r in remappings), remappings


def test_discover_compile_settings_reads_the_project_pin(tmp_path):
    """A via-ir project's own compiler settings are read, never guessed.

    Reproducing a modern deployment byte-for-byte needs the project's optimizer,
    run count and ``via_ir`` flag; a key the project does not write stays unset.
    """
    from blackheart.ingest.solc import discover_compile_settings

    (tmp_path / "foundry.toml").write_text(
        '[profile.default]\nsolc = "0.8.17"\noptimizer = true\n'
        "optimizer_runs = 1000000\nvia_ir = true\nevm_version = \"paris\"\n",
        encoding="utf-8")

    settings = discover_compile_settings(tmp_path)

    assert settings == {
        "solc": "0.8.17",
        "optimizer": True,
        "optimizer_runs": 1000000,
        "via_ir": True,
        "evm_version": "paris",
    }
    # No manifest: nothing is invented.
    assert discover_compile_settings(tmp_path / "missing") == {}


def test_standard_json_input_carries_via_ir():
    """``via_ir`` must reach the standard-JSON settings block (not the argv)."""
    from blackheart.ingest.compile import standard_json_input

    on = standard_json_input({"A.sol": "contract A {}"}, via_ir=True)
    assert on["settings"]["viaIR"] is True
    off = standard_json_input({"A.sol": "contract A {}"}, via_ir=False)
    assert off["settings"]["viaIR"] is False
    # Unset is absent, so a legacy compile keeps the compiler default.
    assert "viaIR" not in standard_json_input({"A.sol": "contract A {}"})["settings"]


def test_compile_sources_resolves_the_pragma_without_entry_files(monkeypatch):
    """With no entry_files the closure is empty; the compiler must still come
    from the source pragmas, not the newest installed binary.

    A bind passes no entry_files, so before the fix every ``deployment bind``
    silently compiled with the newest solc regardless of the pragma.
    """
    from blackheart.ingest import solc as solc_mod

    consulted: dict[str, list[str]] = {}

    def fake_resolve(files, subset):
        consulted["subset"] = sorted(subset)
        return ("solc", "/fake/solc-0.8.17"), ""

    monkeypatch.setattr(solc_mod, "_resolve_pragma_compiler", fake_resolve)

    def fake_run(cmd, **kwargs):
        class _P:
            returncode = 1
            stdout = ""
            stderr = "boom"
        return _P()

    files = {
        "A.sol": "pragma solidity 0.8.17;\ncontract A {}",
        "B.sol": "pragma solidity >=0.8.0;\ncontract B {}",
    }
    solc_mod.compile_sources(files, compiler="", runner=fake_run)

    # The resolver was handed every file, not the empty import closure.
    assert consulted["subset"] == ["A.sol", "B.sol"]


def test_standard_json_input_carries_bytecode_hash():
    """``bytecode_hash = "none"`` must reach settings.metadata.bytecodeHash.

    Without it solc appends an ipfs source hash to the CBOR trailer, so a
    deployment built with ``bytecode_hash = "none"`` is never byte-identical.
    """
    from blackheart.ingest.compile import standard_json_input

    on = standard_json_input({"A.sol": "contract A {}"}, bytecode_hash="none")
    assert on["settings"]["metadata"]["bytecodeHash"] == "none"
    assert "metadata" not in standard_json_input({"A.sol": "contract A {}"})["settings"]


def test_discover_compile_settings_reads_bytecode_hash(tmp_path):
    from blackheart.ingest.solc import discover_compile_settings

    (tmp_path / "foundry.toml").write_text(
        '[profile.default]\nbytecode_hash = "none"\n', encoding="utf-8")
    assert discover_compile_settings(tmp_path) == {"bytecode_hash": "none"}
def test_a_vendored_tree_compiles_with_the_remappings_beside_its_config(tmp_path, monkeypatch):
    """A project declares remappings beside its config, often above the tree.

    A vendored Foundry project keeps ``remappings.txt`` at its root while the
    contracts live in ``src/``. Compiling ``src/`` with no remappings leaves every
    ``@oz/`` import unresolved, and the whole tree silently falls back to the
    lexer -- which is what happened to the Twyne Aave wrapper (63 items).
    """
    import blackheart.ingest.compile as compile_module
    from blackheart.toolchain.enforce import self_test_record

    project = tmp_path / "vendor"
    (project / "lib" / "oz" / "src").mkdir(parents=True)
    (project / "lib" / "oz" / "src" / "T.sol").write_text(
        "pragma solidity 0.8.20; contract T { uint256 public x; }", encoding="utf-8")
    (project / "remappings.txt").write_text("@oz/=lib/oz/\n", encoding="utf-8")
    (project / "src").mkdir()
    (project / "src" / "A.sol").write_text(
        'pragma solidity 0.8.20;\nimport "@oz/src/T.sol";\ncontract A is T {}\n',
        encoding="utf-8")

    captured: dict[str, object] = {}

    def fake_compile(sources, compiler, **kwargs):
        captured["sources"] = dict(sources)
        captured.update(kwargs)
        from blackheart.ingest.compile import CompileOutcome
        return CompileOutcome("solc", "OK", artifacts={}, reason="fake")

    monkeypatch.setattr(compile_module, "find_compiler", lambda: ("solc", "/fake/solc"))
    monkeypatch.setattr(compile_module, "compile_standard_json", fake_compile)
    # The tree's pragma (0.8.20) is resolved to an *installed* compiler; fake that
    # resolution too, so the test needs no real 0.8.20 solc on the host (CI has
    # none). This is about the remapping/inlining passthrough, not compiler choice.
    import blackheart.ingest.solc as solc_module
    monkeypatch.setattr(
        solc_module, "resolve_compiler_for_tree",
        lambda root, files, subset=(): (("solc", "/fake/solc"), ""))

    outcome = compile_module.compile_project(
        project / "src", compatibility=self_test_record(),
        target_component="vendor", repository="blackheart")
    assert outcome.status == "INCOMPLETE", outcome.reason  # no artifacts: fail closed
    # The remapping is keyed the way the source map is keyed -- relative to the
    # project root -- so solc resolves ``@oz/src/T.sol`` from the input itself.
    remappings = captured["remappings"]
    assert "@oz/=lib/oz/" in remappings, remappings
    # The imported library is in the map, not left to the filesystem: standard
    # JSON does not read an arbitrary path, which is what made this a fallback.
    assert "lib/oz/src/T.sol" in captured["sources"], captured["sources"]
    assert captured["entry_files"] == ["src/A.sol"], captured["entry_files"]
    allowed = [Path(str(p)).resolve() for p in captured["allow_paths"]]
    lib_oz = (project / "lib" / "oz").resolve()
    assert any(lib_oz == a or lib_oz.is_relative_to(a) for a in allowed), \
        captured["allow_paths"]


# --------------------------------------------------------------------------- #
# A vendored tree under its own project: the pin and the ``lib/`` sources
# --------------------------------------------------------------------------- #

VENDORED_MAIN = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {IVault} from "my-protocol/interfaces/IVault.sol";

contract Wrapper {
    IVault public immutable vault;
    mapping(address => uint256) public shares;

    constructor(address v) { vault = IVault(v); }

    function deposit(uint256 amount) external {
        vault.pull(msg.sender, amount);
        shares[msg.sender] += amount;
    }

    function withdraw(uint256 amount) external {
        require(shares[msg.sender] >= amount, "no claim");
        shares[msg.sender] -= amount;
        vault.push(msg.sender, amount);
    }
}
"""

VENDORED_LIB = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IVault {
    function pull(address from, uint256 amount) external;
    function push(address to, uint256 amount) external;
}
"""


def _vendored_tree(tmp_path, pin: str = "0.8.20"):
    """A ``src/`` that imports ``lib/`` through the project's own remapping."""
    project = tmp_path / "vendor"
    (project / "src").mkdir(parents=True)
    (project / "lib" / "my-protocol" / "interfaces").mkdir(parents=True)
    (project / "src" / "Wrapper.sol").write_text(VENDORED_MAIN, encoding="utf-8")
    (project / "lib" / "my-protocol" / "interfaces" / "IVault.sol").write_text(
        VENDORED_LIB, encoding="utf-8")
    (project / "remappings.txt").write_text(
        "my-protocol/=lib/my-protocol/\n", encoding="utf-8")
    (project / "foundry.toml").write_text(
        f'[profile.default]\nsrc = "src"\nlibs = ["lib"]\nsolc = "{pin}"\n',
        encoding="utf-8")
    return project


def test_a_foundry_toml_pin_is_read_as_the_declared_compiler(tmp_path):
    """The dominant framework's pin is the most authoritative declaration."""
    from blackheart.ingest.solc import discover_declared_compiler

    project = _vendored_tree(tmp_path, pin="0.8.28")
    assert discover_declared_compiler(project / "src") == "0.8.28"
    assert discover_declared_compiler(project) == "0.8.28"
    # A pin in a named profile is still better than ignoring the file.
    (project / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\n\n[profile.mainnet]\nsolc = "0.8.21"\n',
        encoding="utf-8")
    assert discover_declared_compiler(project / "src") == "0.8.21"


def test_a_vendored_subtree_compiles_its_lib_imports_from_the_project(tmp_path):
    """A ``src/`` under its own project imports ``lib/``; the compile must see it.

    Without the project-wide source map the import is a ParserError and the
    whole tree falls back to the lexer, which reads as coverage loss.
    """
    from blackheart.ingest.compile import find_compiler

    if (find_compiler() or ("",))[0] != "solc":
        pytest.skip("no solc on this host")
    project = _vendored_tree(tmp_path, pin="0.8.20")
    outcome = compile_project(project / "src", compatibility=self_test_record(),
                              target_component="*", repository="blackheart")
    if outcome.status == "BLOCKED" and "no Solidity compiler" in outcome.reason:
        pytest.skip("no solc on this host")
    assert outcome.status == "OK", outcome.reason
    assert outcome.artifacts["Wrapper"].ast, "no source-unit AST"
    assert "IVault" in outcome.artifacts, "the imported library was not compiled"


def test_the_relative_remapping_matches_the_source_keys(tmp_path):
    """A remapping target must be keyed the way the source map is keyed."""
    from blackheart.ingest.compile import _project_root, _relative_remappings
    from blackheart.ingest.solc import discover_compile_inputs

    project = _vendored_tree(tmp_path, pin="0.8.20")
    root = _project_root(project / "src")
    assert root == project.resolve()
    _include, remappings, _libs = discover_compile_inputs(project / "src")
    relative = _relative_remappings(remappings, root)
    assert "my-protocol/=lib/my-protocol/" in relative, relative
    assert all(not target.startswith("/") for target in
               (r.split("=", 1)[1] for r in relative))


def test_a_bare_solc_name_and_an_empty_request_pick_the_same_binary(monkeypatch):
    """One evidence chain must not compile the same source with two versions.

    ``compiler=""`` resolves through the pragma (highest installed that
    satisfies it); a bare ``compiler="solc"`` used to resolve to whatever
    ``resolve_tool`` returned -- often a different, older binary on PATH. The
    compile that produced a runtime and the recompile that checks it then
    disagree, and an identical source reads as a bytecode mismatch. A bare tool
    name must name the *tool*, never the binary.
    """
    import subprocess

    from blackheart.ingest import solc as solc_mod

    source = {"A.sol": "pragma solidity ^0.8.0;\n"
                       "contract A { function f() external pure returns (uint256) "
                       "{ return 1; } }\n"}
    older, newer = "/opt/solc-0.8.20", "/opt/solc-0.8.28"
    monkeypatch.setattr(solc_mod, "_iter_solc_binaries",
                        lambda: iter([((0, 8, 20), Path(older)),
                                      ((0, 8, 28), Path(newer))]))
    # The trap: the resolver still points at the older binary.
    monkeypatch.setattr(solc_mod, "find_solc", lambda: older)

    seen: list[str] = []

    def runner(cmd, **kwargs):
        seen.append(cmd[0])
        return subprocess.CompletedProcess(cmd, 0, stdout='{"contracts": {}}',
                                           stderr="")

    solc_mod.compile_sources(source, compiler="", runner=runner)
    solc_mod.compile_sources(source, compiler="solc", runner=runner)
    assert seen == [newer, newer], seen


def test_the_two_compile_paths_agree_on_the_compiler():
    """`compile_project` builds a runtime; `compile_sources` recompiles to check it.

    They are the two halves of deployment binding, so they must resolve the same
    compiler. They did not: on a host with solc 0.8.26 (the default) and 0.8.28
    (installed by solc-select) beside a `^0.8.20` pragma, `compile_sources`
    picked the newest satisfying release while `resolve_compiler_for_tree` picked
    the default, and the two runtimes differed at byte 13 (`5f80fd` vs `5f5ffd`)
    and in the CBOR trailer (`00081a` vs `00081c`). Every local deployment
    binding then reported `MISMATCH`, which reads as "the source is not the
    deployment" when the truth is "two compilers were used".
    """
    from pathlib import Path

    from blackheart.engines.solidity.base import resolve_tool
    from blackheart.ingest.compile import compile_project
    from blackheart.ingest.solc import compile_sources
    from blackheart.toolchain.enforce import self_test_record

    if resolve_tool("solc") is None:
        pytest.skip("no solc on this host")

    root = Path(__file__).parent / "fixtures" / "solvency"
    project = compile_project(root, compatibility=self_test_record(),
                              target_component="*", repository="blackheart")
    assert project.status == "OK", project.reason
    files = {path.name: path.read_text(encoding="utf-8")
             for path in sorted(root.glob("*.sol"))}
    direct = compile_sources(files)
    assert direct.status == "OK", direct.reason
    from blackheart.ingest.verified import strip_metadata

    def code(raw: str) -> bytes:
        text = raw[2:] if raw.lower().startswith("0x") else raw
        return strip_metadata(bytes.fromhex(text))

    for name in ("VulnerableBank", "SolvencyToken"):
        assert (code(project.artifacts[name].runtime_bytecode)
                == code(direct.artifacts[name].runtime_bytecode)), (
            f"{name} differs between the project compile and the recompile")
        # The CBOR trailer records the source path, so the two may differ there;
        # that is the METADATA_ONLY case the binding already reports honestly.
        assert (project.artifacts[name].runtime_bytecode.lower()[-8:]
                == direct.artifacts[name].runtime_bytecode.lower()[-8:]), (
            f"{name} was built by two different compilers")


def test_a_capitalised_evm_version_is_the_one_solc_accepts():
    """`foundry.toml` writes `Cancun`; solc only accepts `cancun`.

    Passing the display name through verbatim failed the whole compile with
    "Invalid EVM version requested", which dropped every such tree to the lexer
    scanner -- a build failure read as "no AST available".
    """
    from blackheart.ingest.compile import normalise_evm_version, standard_json_input

    assert normalise_evm_version("Cancun") == "cancun"
    assert normalise_evm_version('"Paris"') == "paris"
    assert normalise_evm_version("not-a-version") == ""
    payload = standard_json_input(
        {"A.sol": "contract A {}"}, evm_version="Cancun")
    assert payload["settings"]["evmVersion"] == "cancun"
    unknown = standard_json_input(
        {"A.sol": "contract A {}"}, evm_version="not-a-version")
    assert "evmVersion" not in unknown["settings"]
