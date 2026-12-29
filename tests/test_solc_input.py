"""A contract's own solc build input: read it, compile it verbatim, bind with it.

Measured on Across's Optimism SpokePool (2026-12-29): the published input
recompiles to the deployed runtime byte-for-byte, while the tool recompiled the
Sourcify bundle with guessed settings and reported ``STALE_SOURCE``. These tests
pin the reader, the verbatim compile and the binding that uses it -- on a small
fixture whose artifact and input are real (generated with solc 0.8.23), not
hand-written bytecode.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from blackheart.ingest.compile import compile_solc_input
from blackheart.ingest.deployment import bind_deployment
from blackheart.ingest.equivalence import check_equivalence
from blackheart.ingest.solc import _versioned_solc, compile_sources
from blackheart.ingest.solc_input import (
    SolcInputError,
    find_solc_input,
    load_solc_input,
)

FIXTURE = Path(__file__).parent / "fixtures" / "solc_input"
ARTIFACT = FIXTURE / "deployments" / "testnet" / "Vault.json"
INPUT = FIXTURE / "deployments" / "testnet" / "solcInputs" / "a1b2c3d4e5f6.json"


def _solc() -> str:
    found = _versioned_solc("0.8.23")
    if not found:
        pytest.skip("solc 0.8.23 is not installed (the fixture was built with it)")
    return found


def _artifact() -> dict:
    return json.loads(ARTIFACT.read_text(encoding="utf-8"))


def test_the_input_is_read_with_its_sources_and_its_settings():
    loaded = load_solc_input(INPUT, compiler_version="0.8.23")

    assert set(loaded.sources) == {"contracts/Vault.sol", "@lib/Math.sol"}
    assert "library Math" in loaded.sources["@lib/Math.sol"]
    settings = loaded.compile_settings()
    assert settings["optimizer"] is True
    assert settings["optimizer_runs"] == 200
    assert settings["evm_version"] == "shanghai"
    assert settings["bytecode_hash"] == "ipfs"
    assert "via_ir" not in settings, "viaIR is absent in this build, not false"
    # ``debug.revertStrings`` is worth ~40 bytes here and ~1 KB on a real
    # contract: a build that used it cannot be reproduced without it.
    assert settings["revert_strings"] == "strip"
    assert loaded.compiler_version == "0.8.23"


def test_the_published_input_recompiles_to_the_deployed_runtime_byte_for_byte():
    loaded = load_solc_input(INPUT, compiler_version="0.8.23")

    outcome = compile_solc_input(loaded, _solc())

    assert outcome.status == "OK", outcome.reason
    runtime = outcome.artifacts["Vault"].runtime_bytecode
    deployed = _artifact()["deployedBytecode"].removeprefix("0x")
    assert runtime.lower() == deployed.lower()
    # The setting this input records is load-bearing: the same sources and
    # settings without ``revertStrings: strip`` carry the revert string and are
    # larger, which is exactly the mismatch that read as STALE_SOURCE.
    from blackheart.ingest.compile import compile_standard_json
    plain = compile_standard_json(
        dict(loaded.sources), _solc(), optimizer=True, optimizer_runs=200,
        evm_version="shanghai", bytecode_hash="ipfs")
    assert plain.status == "OK", plain.reason
    assert len(plain.artifacts["Vault"].runtime_bytecode) > len(runtime)


def test_the_binding_is_exact_from_the_inputs_own_settings():
    loaded = load_solc_input(INPUT, compiler_version="0.8.23")
    deployed = bytes.fromhex(_artifact()["deployedBytecode"].removeprefix("0x"))

    report = check_equivalence(
        dict(loaded.sources), deployed, compiler=_solc(),
        contract_name="Vault", **loaded.compile_settings(),
    )

    assert report.binding.get("status") == "EXACT", report.binding


def test_a_bare_import_resolves_from_the_staged_project():
    """The staged project nests sources under ``src/``; a bare import must find them.

    Before the fix the compiler was told ``Source "@lib/Math.sol" not found`` for a
    file that was on disk one directory away (measured on Across's build input).
    """
    outcome = compile_sources(
        {
            "contracts/Vault.sol": (FIXTURE / "contracts" / "Vault.sol").read_text(),
            "@lib/Math.sol": (FIXTURE / "@lib" / "Math.sol").read_text(),
        },
        compiler=_solc(),
    )

    assert outcome.status == "OK", outcome.reason
    assert "Vault" in outcome.artifacts, sorted(outcome.artifacts)


def test_a_tree_that_publishes_one_input_finds_it_by_component():
    loaded, reason = find_solc_input(FIXTURE, component="Vault")

    assert reason == ""
    assert loaded is not None
    assert loaded.path.endswith("a1b2c3d4e5f6.json")
    assert loaded.compiler_version.startswith("0.8.23")
    assert loaded.address == "0x000000000000000000000000000000000000dEaD"


def test_an_unknown_component_is_not_guessed():
    loaded, reason = find_solc_input(FIXTURE, component="SomethingElse")

    assert loaded is None
    assert "no deployments" in reason


def test_a_structural_source_is_refused_rather_than_fetched():
    bad = FIXTURE / "deployments" / "testnet" / "solcInputs" / "urls.json"
    bad.write_text(json.dumps({
        "language": "Solidity",
        "sources": {"A.sol": {"urls": ["https://example.invalid/A.sol"]}},
        "settings": {},
    }), encoding="utf-8")
    try:
        with pytest.raises(SolcInputError, match="no inline content"):
            load_solc_input(bad)
    finally:
        bad.unlink()


def test_bind_deployment_refuses_an_unusable_input_before_touching_the_chain():
    binding = bind_deployment(
        "0x000000000000000000000000000000000000dEaD", 1,
        repository="acme/contracts", commit="deadbeef",
        rpc_url="http://127.0.0.1:1", solc_input="/nonexistent/input.json",
    )

    assert not binding.bound
    assert binding.missing == ["solc_input"]
    assert "unusable" in binding.reason


def test_the_pipeline_models_the_build_input_instead_of_the_checkout(tmp_path):
    """``pipeline --solc-input`` takes its surface from the build, not a guess."""
    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    result = run_source_pipeline(PipelineConfig(
        source_path=str(FIXTURE), contract_name="Vault",
        solc_input=str(INPUT), compiler="0.8.23",
        max_depth=1, time_budget=120, scan_leads=False, auto_install=False,
    ))

    assert result.coverage.get("status") == "SOLC_INPUT"
    assert result.coverage.get("sources") == 2
    assert result.coverage.get("settings", {}).get("revert_strings") == "strip"
    # Never BLOCKED on the tree's other languages: the build's own source list
    # is this run's surface, and the stage says so.
    assert result.status != "BLOCKED", result.reasons
