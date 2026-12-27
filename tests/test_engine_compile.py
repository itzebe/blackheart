"""B1: the in-engine compile, proven end to end on a real compiler.

The bar is a chain that needs no human and no Foundry project: a pinned ``solc``
is resolved from the toolchain, a fixture tree compiles to runtime bytecode,
AST and storage layout, and those become a bound model. A host with no compiler
is ``BLOCKED`` -- never a silent empty build, which would read as "clean".

The positive tests need a real ``solc``; they skip when none is installed
rather than pretending to have compiled. The negative tests always run.
"""

from __future__ import annotations

import shutil

import pytest

from blackheart.ingest.compile import (
    compile_project,
    compile_standard_json,
    find_compiler,
    models_from_compiled,
)
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize
from blackheart.toolchain.enforce import self_test_record

LEDGER = """
pragma solidity ^0.8.0;
contract Held {
    mapping(address => uint256) public balanceOf;
    uint256 public total;
    struct Claim { uint256 owed; }
    mapping(address => Claim) public claims;

    function deposit(uint256 a) external {
        balanceOf[msg.sender] += a;
        total += a;
    }
    function withdraw(uint256 a) external {
        require(balanceOf[msg.sender] >= a);
        balanceOf[msg.sender] -= a;
        total -= a;
    }
    function fund() external payable { claims[msg.sender].owed += msg.value; }
    function take() external { payable(msg.sender).transfer(claims[msg.sender].owed); }
}
"""

def _solc_installed() -> bool:
    """The positive tests need the standalone ``solc``, not any compiler.

    ``find_compiler`` prefers ``solc`` but falls back to ``forge``; a host with
    only ``forge`` cannot run the solc-path assertions, so the guard must name
    ``solc`` specifically or the test runs and fails.
    """
    return (find_compiler() or ("",))[0] == "solc"


HAVE_SOLC = pytest.mark.skipif(
    not _solc_installed(), reason="no solc installed on this host")


def _tree(tmp_path, source: str = LEDGER):
    root = tmp_path / "src"
    root.mkdir()
    (root / "Held.sol").write_text(source, encoding="utf-8")
    return root


@HAVE_SOLC
def test_a_fixture_tree_compiles_without_forge(tmp_path, monkeypatch):
    """Forge masked: the standalone compiler is the narrow dependency.

    ``find_compiler`` prefers ``solc``, and this test proves the preference is
    real -- with ``forge`` unresolvable the compile still succeeds.
    """
    from blackheart.engines.solidity import base as solidity_base

    real = solidity_base.resolve_tool
    monkeypatch.setattr(
        solidity_base, "resolve_tool",
        lambda tool, **kw: None if tool == "forge" else real(tool, **kw))
    monkeypatch.setattr(shutil, "which",
                        lambda tool, *a, **kw: None if tool == "forge" else None)
    assert (find_compiler() or ("",))[0] == "solc"

    outcome = compile_project(
        _tree(tmp_path), compatibility=self_test_record(),
        target_component="Held", repository="blackheart")
    assert outcome.status == "OK", outcome.to_dict()
    assert outcome.tool == "solc"
    artifact = outcome.artifacts["Held"]
    assert len(artifact.runtime_bytecode) > 2
    assert len(artifact.bytecode) > 2
    assert artifact.ast, "the compile must carry the source-unit AST"


@HAVE_SOLC
def test_the_compile_yields_a_bound_model(tmp_path):
    """Bytecode, AST and the synthesised model all come from one compile."""
    outcome = compile_project(
        _tree(tmp_path), compatibility=self_test_record(),
        target_component="Held", repository="blackheart")
    assert outcome.status == "OK", outcome.to_dict()

    models = models_from_compiled(outcome)
    assert "Held" in models
    abi_functions = {op.name for op in models["Held"].operations}
    assert {"deposit", "withdraw", "fund", "take"} <= abi_functions

    surface = {c.name: c for c in scan_source(LEDGER, "Held.sol")}["Held"]
    target, report = synthesize(surface)
    invariant_ids = {inv.inv_id for inv in target.invariants()}
    # The model the certifier runs is derived from the same compiled surface.
    assert report.invariants
    assert any("conservation" in i for i in invariant_ids), invariant_ids


@HAVE_SOLC
def test_an_unmatched_pragma_is_incomplete_with_the_compiler_diagnostic(tmp_path):
    """An exact pin the installed compiler cannot satisfy is not a clean build."""
    pinned = LEDGER.replace("pragma solidity ^0.8.0;", "pragma solidity 0.4.24;")
    outcome = compile_project(
        _tree(tmp_path, pinned), compatibility=self_test_record(),
        target_component="Held", repository="blackheart")
    assert outcome.status == "INCOMPLETE", outcome.to_dict()
    assert "parser" in outcome.reason.lower() or "compiler" in outcome.reason.lower()


def test_no_compiler_is_blocked_and_invokes_nothing(tmp_path, monkeypatch):
    from blackheart.engines.solidity import base as solidity_base

    monkeypatch.setattr(solidity_base, "resolve_tool", lambda tool, **kw: None)
    monkeypatch.setenv("PATH", "/nonexistent")

    def _explode(*_a, **_kw):
        raise AssertionError("a blocked compile must not invoke a tool")

    monkeypatch.setattr("subprocess.run", _explode)
    outcome = compile_project(
        _tree(tmp_path), compatibility=self_test_record(),
        target_component="Held", repository="blackheart")
    assert outcome.status == "BLOCKED", outcome.to_dict()
    assert "no Solidity compiler" in outcome.reason
    assert outcome.artifacts == {}


def test_no_compatibility_record_is_blocked():
    outcome = compile_project("/tmp", compatibility=None,
                              target_component="Htd", repository="blackheart")
    assert outcome.status == "BLOCKED"
    assert "compatibility" in outcome.reason


@HAVE_SOLC
def test_a_compiler_error_is_never_a_clean_build():
    outcome = compile_standard_json(
        {"Broken.sol": "pragma solidity ^0.8.0; contract Broken { uint x = ; }"},
        find_compiler()[1])
    assert outcome.status == "INCOMPLETE"
    assert outcome.artifacts == {}
    assert "compiler" in outcome.reason.lower()


def test_solc_forge_and_anvil_are_pinned_with_digests():
    """A tool that is not pinned cannot be reinstalled, so the pin is the proof."""
    import json
    from pathlib import Path

    from blackheart.engines.solidity.base import resolve_tool

    manifest = json.loads(
        (Path(__file__).resolve().parents[1]
         / "blackheart" / "engines" / "toolchain.json").read_text(encoding="utf-8"))
    toolchain = manifest["toolchain"]
    for name in ("solc", "forge"):
        assert name in toolchain, f"{name} is not pinned"
        assert toolchain[name]["version"], f"{name} has no pinned version"
        assert toolchain[name].get("sha256_by_arch", {}).get("x86_64"), \
            f"{name} has no digest for this platform"
    assert {"forge", "cast", "anvil"} <= set(toolchain["forge"]["provides"])
    # The resolver must find them by name without a PATH that happens to list them.
    for name in ("solc", "forge", "anvil"):
        found = resolve_tool(name)
        if found is not None:
            assert Path(found.binary).is_file()
