from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from blackheart.engines.fork_harness import generate_fork_harness
from blackheart.hypothesis.mining import mine_invariants
from blackheart.ingest.solidity import scan_source
from blackheart.program_intel.scope_binding import bind_policy
from blackheart.readiness import check_toolchain

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


def test_toolchain_check_is_live_and_reports_a_missing_binary():
    result = check_toolchain(required=("definitely-not-a-real-tool",), recommended=())
    assert not result.ready
    assert result.missing == ("definitely-not-a-real-tool",)
    assert "definitely-not-a-real-tool" in result.to_dict()["missing"]


def test_scope_binding_requires_appendix_addresses():
    text = """Only the addresses in Appendix A are in scope.
Chains: Ethereum mainnet and Base.
## Appendix A
- 0x1111111111111111111111111111111111111111
- 0x2222222222222222222222222222222222222222
"""
    binding = bind_policy(text, source="policy.md")
    assert binding.verified
    assert binding.appendix_required
    assert 1 in binding.chains and 8453 in binding.chains
    assert binding.allows("0x1111111111111111111111111111111111111111", 1)[0]
    assert not binding.allows("0x3333333333333333333333333333333333333333", 1)[0]
    assert not binding.allows("0x1111111111111111111111111111111111111111", 10)[0]


def test_scope_binding_refuses_an_unparsed_appendix():
    binding = bind_policy("Only the addresses in Appendix A are in scope.")
    assert not binding.verified
    assert not binding.addresses
    assert any("Appendix A" in u for u in binding.uncertainties)


def test_invariant_mining_finds_conservation_on_a_token():
    source = (FIXTURES / "token" / "Token.sol").read_text(encoding="utf-8")
    contracts = scan_source(source, str(FIXTURES / "token" / "Token.sol"))
    found = {i.kind for c in contracts for i in mine_invariants(c)}
    assert "conservation" in found
    assert any(i.attacker_outcome for c in contracts for i in mine_invariants(c))


def test_fork_harness_is_generated_from_an_abi():
    abi = [
        {"type": "function", "name": "setOwner", "stateMutability": "nonpayable",
         "inputs": [{"type": "address"}]},
        {"type": "function", "name": "owner", "stateMutability": "view", "inputs": []},
    ]
    harness = generate_fork_harness(
        abi, address="0x1111111111111111111111111111111111111111", chain_id=1)
    assert harness.tested == ("setOwner(address)",)
    assert "createSelectFork" in harness.solidity
    assert "abi.encodeWithSignature" in harness.solidity
    assert "owner(): view/pure" in harness.skipped[0]


@pytest.mark.skipif(shutil.which("solc") is None, reason="solc is not installed")
def test_compiler_ir_resolves_an_internal_call(tmp_path: Path):
    from blackheart.ingest.ir import build_ir, compile_ast

    source = tmp_path / "Internal.sol"
    source.write_text(
        "// SPDX-License-Identifier: MIT\n"
        "pragma solidity ^0.8.20;\n"
        "contract Internal {\n"
        "    uint256 public x;\n"
        "    function f() external { g(); }\n"
        "    function g() internal { x = 1; }\n"
        "}\n",
        encoding="utf-8",
    )
    ast, sources = compile_ast(source)
    program = build_ir(ast, sources)
    assert program.summary()["complete"]
    assert program.callgraph["Internal.f()"] == ("Internal.g()",)
