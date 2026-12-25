"""Selector clashes are computed from real signatures, never assumed.

The selector is ``keccak256(canonical_signature)[:4]``; these tests pin the
computation against two canonical values and against a documented collision in
the wild (``burn(uint256)`` and ``collate_propagate_storage(bytes16)`` both hash
to ``0x42966c68``).
"""

from __future__ import annotations

import json
from pathlib import Path

from blackheart.ingest.selector_clash import (
    SelectorClashReport,
    find_clashes,
    scan_tree,
    selector,
    selector_hex,
)
from blackheart.invariants.grief_targets import UPGRADE_TO

FIXTURE = Path(__file__).parent / "fixtures" / "selector_clash"


def test_the_selector_computation_matches_canonical_values():
    # Two values anyone can check against any 4byte directory.
    assert selector_hex("transfer(address,uint256)") == "0xa9059cbb"
    assert selector_hex("upgradeTo(address)") == "0x3659cfe6"
    assert selector("transfer(address,uint256)") == 0xA9059CBB


def test_the_documented_wild_collision_is_a_real_collision():
    assert selector_hex("burn(uint256)") == "0x42966c68"
    assert selector_hex("collate_propagate_storage(bytes16)") == "0x42966c68"
    assert selector("burn(uint256)") == selector("collate_propagate_storage(bytes16)")


def test_the_model_constant_is_the_derived_selector():
    """The model's concrete selector is the real one, not a placeholder."""
    assert UPGRADE_TO == selector("upgradeTo(address)")


def test_the_same_signature_twice_is_not_a_clash():
    """An interface beside its implementation is one function, not a clash."""
    assert find_clashes([("transfer(address,uint256)", "IERC20"),
                         ("transfer(address,uint256)", "Token")]) == []


def test_two_signatures_on_one_selector_is_a_clash():
    clashes = find_clashes([("burn(uint256)", "Proxy"),
                            ("collate_propagate_storage(bytes16)", "Impl")])
    assert len(clashes) == 1
    assert clashes[0].hex == "0x42966c68"
    assert {clashes[0].first, clashes[0].second} == {
        "burn(uint256)", "collate_propagate_storage(bytes16)"}
    assert set(clashes[0].contracts) == {"Proxy", "Impl"}


def test_scan_tree_finds_the_fixture_clash():
    report = scan_tree(FIXTURE)
    assert isinstance(report, SelectorClashReport)
    assert report.complete
    assert report.functions_read >= 2
    assert len(report.clashes) == 1
    clash = report.clashes[0]
    assert clash.hex == "0x42966c68"
    assert set(clash.contracts) == {"ClashProxy", "ClashImpl"}
    assert "0x42966c68" in report.render()


def test_scan_tree_on_a_tree_without_a_clash_is_complete_and_empty():
    report = scan_tree(Path(__file__).parent / "fixtures" / "solvency")
    assert report.complete
    assert report.clashes == []


def test_the_cli_reports_the_clash_and_exits_zero():
    from blackheart.cli import main

    assert main(["selector-clash", str(FIXTURE)]) == 0


def test_the_cli_json_carries_the_derived_selector(capsys):
    from blackheart.cli import main

    assert main(["selector-clash", str(FIXTURE), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["complete"] is True
    assert payload["functions_read"] >= 2
    assert payload["clashes"][0]["selector"] == "0x42966c68"
    assert payload["clashes"][0]["first"] != payload["clashes"][0]["second"]


def test_a_contract_type_from_another_file_canonicalises_to_address(tmp_path):
    """A type declared in a sibling file must resolve, not leave the function unchecked.

    On Across v6.1.2 the canonicaliser ran per file, so every parameter typed by
    an interface declared elsewhere was skipped: 58 of 433 functions went
    unchecked and the sweep could not be called complete.
    """
    (tmp_path / "types.sol").write_text(
        "pragma solidity 0.8.20;\ncontract Target {}\n", encoding="utf-8"
    )
    (tmp_path / "user.sol").write_text(
        "pragma solidity 0.8.20;\n"
        "interface IThing { function withdraw(Target t, uint256 n) external; }\n"
        "contract User { function take(Target t) external {} }\n",
        encoding="utf-8",
    )
    report = scan_tree(tmp_path)
    assert report.skipped == []
    # Only the deployed contract is counted; the interface is not a runtime.
    assert report.functions_read == 1
    assert report.complete


def test_a_qualified_struct_type_resolves(tmp_path):
    """``IPermit2.PermitTransferFrom`` is looked up by its own name."""
    (tmp_path / "a.sol").write_text(
        "pragma solidity 0.8.20;\n"
        "interface IPermit2 {\n"
        "    struct PermitTransferFrom { uint256 nonce; uint256 deadline; }\n"
        "    function permitTransferFrom(PermitTransferFrom memory p) external;\n"
        "}\n",
        encoding="utf-8",
    )
    report = scan_tree(tmp_path)
    assert report.skipped == []
    assert report.complete


def test_a_name_declared_twice_with_different_shapes_is_refused(tmp_path):
    """A selector built from the wrong declaration is a wrong selector.

    Two contracts declaring ``struct Data`` differently make the simple name
    ambiguous; the function is reported unchecked rather than given a selector
    that may belong to the other declaration.
    """
    (tmp_path / "a.sol").write_text(
        "pragma solidity 0.8.20;\n"
        "contract A {\n"
        "    struct Data { uint256 x; }\n"
        "    function take(Data memory d) external {}\n"
        "}\n"
        "contract B {\n"
        "    struct Data { address a; uint256 b; }\n"
        "    function take(Data memory d) external {}\n"
        "}\n",
        encoding="utf-8",
    )
    report = scan_tree(tmp_path)
    assert not report.complete
    assert len(report.skipped) == 2


def test_a_type_imported_from_a_dependency_is_a_declaration(tmp_path):
    """A type from ``lib/``/``node_modules`` is readable, never a target.

    Across's only unchecked function was ``retrieve(IERC20Upgradeable)``: the
    type lives in an npm package, so the name index -- which walked the scan
    root only -- could not see it. The remappings are read from the tree *and*
    its ancestors, because a project is scanned at ``contracts/`` while
    ``remappings.txt`` sits one level up.
    """
    project = tmp_path / "proj"
    (project / "deps" / "oz").mkdir(parents=True)
    (project / "src").mkdir()
    (project / "remappings.txt").write_text("oz/=deps/oz/\n", encoding="utf-8")
    (project / "deps" / "oz" / "IToken.sol").write_text(
        "pragma solidity 0.8.20;\ninterface IToken { function transfer(address,uint256) external; }\n",
        encoding="utf-8",
    )
    (project / "src" / "A.sol").write_text(
        "pragma solidity 0.8.20;\n"
        'import "oz/IToken.sol";\n'
        "contract A { function take(IToken t) external {} }\n",
        encoding="utf-8",
    )
    report = scan_tree(project / "src")
    assert report.skipped == []
    assert report.functions_read == 1
    assert report.complete
