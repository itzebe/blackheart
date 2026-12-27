"""One tree-hygiene rule: what a tree *is* is a claim about its own code.

The defect these tests pin: ``detect_language`` counted every file, so a Vyper
protocol whose test suite is Python was decided to be a Python project and the
Solidity pipeline refused it as "not Solidity, its language is Python" -- the
target's real language never reached the engine that models it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart import source_tree
from blackheart.ingest import detect_language


def _write(root: Path, relative: str, text: str = "") -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text or "# placeholder\n", encoding="utf-8")


def test_a_vyper_protocol_with_a_python_suite_is_vyper(tmp_path: Path) -> None:
    """Curve's shape: 21 Vyper contracts, 60 Python test files."""
    for index in range(21):
        _write(tmp_path, f"contracts/Pool{index}.vy", "@external\ndef f():\n    pass\n")
    for index in range(60):
        _write(tmp_path, f"tests/test_pool_{index}.py", "def test_x():\n    pass\n")
    _write(tmp_path, "ape-config.yaml", "name: curve\n")

    assert detect_language(str(tmp_path)) == "vyper"


def test_a_python_project_is_still_python(tmp_path: Path) -> None:
    for index in range(4):
        _write(tmp_path, f"pkg/token_{index}.py", "class Token:\n    pass\n")
    for index in range(9):
        _write(tmp_path, f"tests/test_token_{index}.py", "def test_x():\n    pass\n")

    assert detect_language(str(tmp_path)) == "python"


def test_a_suite_only_tree_still_answers_for_itself(tmp_path: Path) -> None:
    """Nothing production is left, so the fallback counts every file.

    A tree that is only a suite is a tree the detector can see; answering
    ``unknown`` about it would make every reader treat a real tree as empty.
    """
    for index in range(3):
        _write(tmp_path, f"tests/test_a_{index}.py", "def test_x():\n    pass\n")

    assert detect_language(str(tmp_path)) == "python"


def test_a_vendored_dependency_is_not_evidence_of_the_tree_s_language(
        tmp_path: Path) -> None:
    for index in range(3):
        _write(tmp_path, f"src/Vault{index}.sol", "contract Vault {}\n")
    for index in range(12):
        _write(tmp_path, f"vendor/npm/pkg/file_{index}.py", "x = 1\n")

    assert detect_language(str(tmp_path)) == "solidity"


def test_a_manifest_is_still_decisive(tmp_path: Path) -> None:
    _write(tmp_path, "Cargo.toml", "[package]\nname='x'\n")
    _write(tmp_path, "pallets/assets/src/lib.rs", "pub fn f() {}\n")

    assert detect_language(str(tmp_path)) == "rust"


def test_a_single_file_is_decided_by_its_own_suffix(tmp_path: Path) -> None:
    file = tmp_path / "Pool.vy"
    file.write_text("@external\ndef f():\n    pass\n", encoding="utf-8")

    assert detect_language(str(file)) == "vyper"


@pytest.mark.parametrize("relative,production", [
    ("src/Vault.sol", True),
    ("contracts/Pool.vy", True),
    ("tests/test_pool.py", False),
    ("test/Vault.t.sol", False),
    ("script/Deploy.s.sol", False),
    ("corpus/echidna/foundry/Test.1234.sol", False),
    ("lib/forge-std/src/Test.sol", False),
    ("node_modules/@openzeppelin/contracts/Token.sol", False),
    ("out/Vault.sol", False),
    ("vendor/npm/pkg/Helper.sol", False),
])
def test_the_hygiene_rule_classifies_each_path(relative: str, production: bool) -> None:
    assert source_tree.is_production_path(relative) is production


def test_a_vendored_source_is_still_readable_by_a_reader(tmp_path: Path) -> None:
    """``vendor`` is not evidence of a language, but it can hold real source.

    The Twyne wrapper keeps compilable sources under ``vendor/``; excluding it
    from the *language* decision must not hide it from the *model*.
    """
    _write(tmp_path, "vendor/src/Wrapper.sol", "contract Wrapper {}\n")

    from blackheart.control import load_source_tree

    assert "vendor/src/Wrapper.sol" in load_source_tree(tmp_path)
    assert source_tree.is_production_path("vendor/src/Wrapper.sol") is False


def test_the_vyper_model_reads_production_modules_only(tmp_path: Path) -> None:
    """A harness ``.vy`` is not part of the protocol's surface."""
    _write(tmp_path, "contracts/Pool.vy",
           "@external\ndef exchange():\n    pass\n")
    _write(tmp_path, "tests/mocks/MockToken.vy",
           "@external\ndef mint():\n    pass\n")

    from blackheart.ingest.source_model import derive_model_target

    derived = derive_model_target(str(tmp_path))
    assert derived.language == "vyper"
    assert derived.target.model_coverage["contracts"] == ["Pool"]
    assert sorted(op.name for op in derived.target.ops()) == ["Pool.exchange"]


def test_an_echidna_harness_copy_does_not_shadow_the_production_contract(tmp_path: Path) -> None:
    """A fuzzing harness disables guards so the fuzzer can reach the body.

    Frax's ``src/echidna/FraxswapPairV2.sol`` declares ``contract FraxswapPair``
    with ``setFee(...) external /*onlyOwnerOrFactory*/`` -- the guard commented
    out. Reading it as production reported a guarded setter as unguarded (a false
    positive). The harness dir is excluded, so the production contract is the one
    the model reads, with its guard intact.
    """
    from blackheart.control import load_source_tree
    from blackheart.ingest.model_gap import _scan_registry

    _write(tmp_path, "src/Pair.sol", """
pragma solidity ^0.8.19;
contract Pair {
    address public factory;
    uint256 public fee;
    constructor() { factory = msg.sender; }
    modifier onlyFactory() { require(msg.sender == factory, "no"); _; }
    function setFee(uint256 f) external onlyFactory { fee = f; }
}
""")
    _write(tmp_path, "echidna/Pair.sol", """
pragma solidity ^0.8.19;
contract Pair {
    address public factory;
    uint256 public fee;
    function setFee(uint256 f) external /*onlyFactory*/ { fee = f; }
}
""")
    assert source_tree.is_production_path("echidna/Pair.sol") is False
    assert source_tree.is_production_path("src/Pair.sol") is True
    files = load_source_tree(str(tmp_path), suffixes=(".sol",))
    contracts = [c for c in _scan_registry(files).values() if c.name == "Pair"]
    assert len(contracts) == 1
    assert contracts[0].path == "src/Pair.sol"
    set_fee = next(f for f in contracts[0].functions if f.name == "setFee")
    assert "onlyFactory" in set_fee.modifiers
