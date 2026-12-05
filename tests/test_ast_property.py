"""The AST-derived property inference: a getter name alone is not a property."""

from pathlib import Path

import pytest

from blackheart.control import load_source_tree
from blackheart.engines.harnessgen import generate_harness
from blackheart.ingest.ast_property import derive_properties
from blackheart.ingest.compile import find_compiler
from blackheart.ingest.solc import compile_sources

ROOT = Path(__file__).resolve().parents[1]
TOKEN = ROOT / "tests/fixtures/token"

pytestmark = pytest.mark.skipif(
    find_compiler() is None, reason="no Solidity compiler is installed")


@pytest.fixture(scope="module")
def asts() -> dict[str, dict]:
    files = load_source_tree(TOKEN)
    compiled = compile_sources(files, project_root=str(TOKEN))
    assert compiled.ok, compiled.reason
    return {name: art.ast for name, art in compiled.artifacts.items() if art.ast}


def test_supply_and_owner_are_derived_from_the_ast(asts: dict[str, dict]) -> None:
    props = derive_properties(asts["VulnerableTokenWithOwner"], "VulnerableTokenWithOwner")
    kinds = {p.kind: p for p in props}
    assert kinds["supply-conservation"].getter == "totalSupply"
    assert "mint" in kinds["supply-conservation"].writers
    assert kinds["owner-unchanged"].getter == "owner"
    assert "transferOwnership" in kinds["owner-unchanged"].writers


def test_a_plain_token_derives_only_supply(asts: dict[str, dict]) -> None:
    props = derive_properties(asts["VulnerableToken"], "VulnerableToken")
    assert [p.kind for p in props] == ["supply-conservation"]


def test_ast_driven_harness_uses_the_derived_getters(asts: dict[str, dict]) -> None:
    files = load_source_tree(TOKEN)
    plan = generate_harness(
        files, "VulnerableTokenWithOwner", ast=asts["VulnerableTokenWithOwner"])
    assert "token.totalSupply() == initialSupply" in plan.solidity
    assert "token.owner() == initialOwner" in plan.solidity
