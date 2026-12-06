"""Acceptance bar for cross-file inheritance resolution.

The claim is narrow: a contract's imported bases are resolved against the file
it actually imports, so an inherited helper is modelled instead of invisible —
and an ambiguous import is refused rather than guessed.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.ingest.imports import build_index, parse_imports, resolve_import
from blackheart.ingest.synthesis_metric import measure_synthesis

BASE = """
pragma solidity 0.8.20;
abstract contract Base {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    function _credit(address to, uint256 amount) internal {
        balances[to] += amount;
        totalSupply += amount;
    }
}
"""

CHILD = """
pragma solidity 0.8.20;
import "./Base.sol";
contract Child is Base {
    function deposit(uint256 amount) external { _credit(msg.sender, amount); }
}
"""


def test_parse_imports_reads_every_solidity_form():
    source = """
    import "./A.sol";
    import {B, C} from "./B.sol";
    import * as D from "dep/D.sol";
    import "./A.sol";
    """
    assert parse_imports(source) == ["./A.sol", "./B.sol", "dep/D.sol"]


def test_relative_import_resolves_against_the_importer(tmp_path: Path):
    (tmp_path / "Base.sol").write_text(BASE)
    child = tmp_path / "Child.sol"
    child.write_text(CHILD)
    index = build_index(tmp_path)
    assert resolve_import("./Base.sol", child, index) == tmp_path / "Base.sol"


def test_a_vendored_import_resolves_by_unique_suffix(tmp_path: Path):
    vendored = (tmp_path / "vendor" / "lib" / "oz" / "contracts"
                / "token" / "ERC20.sol")
    vendored.parent.mkdir(parents=True)
    vendored.write_text("pragma solidity 0.8.20; contract ERC20 {}")
    importer = tmp_path / "src" / "V.sol"
    importer.parent.mkdir(parents=True)
    importer.write_text("")
    index = build_index(tmp_path)
    assert resolve_import("contracts/token/ERC20.sol", importer, index) == vendored


def test_an_ambiguous_import_is_not_guessed(tmp_path: Path):
    for name in ("a", "b"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "Base.sol").write_text(BASE)
    importer = tmp_path / "Child.sol"
    importer.write_text("")
    index = build_index(tmp_path)
    assert resolve_import("Base.sol", importer, index) is None


def test_a_contract_inherits_an_imported_base(tmp_path: Path):
    (tmp_path / "Base.sol").write_text(BASE)
    (tmp_path / "Child.sol").write_text(CHILD)
    metric = measure_synthesis(tmp_path)
    # Child.deposit is modelled only because Base._credit resolved across files.
    assert metric.operations == 1
    assert metric.modelled == 1
    assert metric.rate == 1.0
    assert "internal-call" not in metric.categories


def test_a_remapping_resolves_a_vendored_import(tmp_path: Path):
    from blackheart.ingest.imports import read_remappings

    lib = tmp_path / "lib" / "forge-std" / "src"
    lib.mkdir(parents=True)
    (lib / "Test.sol").write_text(BASE.replace("Base", "Test"))
    (tmp_path / "remappings.txt").write_text("forge-std/=lib/forge-std/src/\n")
    importer = tmp_path / "src" / "Child.sol"
    importer.parent.mkdir()
    importer.write_text('import "forge-std/Test.sol";\n')

    index = build_index(tmp_path)
    resolved = resolve_import("forge-std/Test.sol", importer, index,
                              read_remappings(tmp_path))
    assert resolved == (lib / "Test.sol")
    # Without the remapping the same import does not resolve.
    assert resolve_import("forge-std/Test.sol", importer, index) is None
