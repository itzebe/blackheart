"""Acceptance bar for the import resolver: real bases are read, missing ones named.

The scanner reads a tree's own contracts; the bases they inherit live under
``lib/`` and are skipped by the hygiene. ``resolve_tree`` follows each import into
``lib/`` through the project's remappings and reads the *real* dependency, so an
inherited guard or internal call resolves instead of reading as a gap -- and an
import that is not on disk becomes a named gap with the command that fetches it,
never a guessed contract.
"""
from __future__ import annotations

from blackheart.ingest.import_resolve import resolve_tree
from blackheart.ingest.model_gap import profile_tree

VAULT = """pragma solidity ^0.8.24;
import "@openzeppelin/contracts/access/Ownable.sol";
contract Vault is Ownable {
    uint256 public total;
    function sweep() external onlyOwner { total = 1; }
}
"""

OWNABLE = """pragma solidity ^0.8.24;
abstract contract Ownable {
    address private _owner;
    modifier onlyOwner() { require(msg.sender == _owner, "owner"); _; }
}
"""


def _write(root, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def test_a_present_dependency_is_read_from_lib(tmp_path):
    _write(tmp_path, "src/Vault.sol", VAULT)
    _write(tmp_path, "lib/openzeppelin-contracts/contracts/access/Ownable.sol", OWNABLE)

    registry, gaps = resolve_tree(tmp_path)

    assert "Ownable" in registry
    assert gaps == ()


def test_a_missing_dependency_is_a_named_gap_with_a_remedy(tmp_path):
    _write(tmp_path, "src/Vault.sol", VAULT)

    registry, gaps = resolve_tree(tmp_path)

    assert "Ownable" not in registry
    assert len(gaps) == 1
    gap = gaps[0]
    assert gap.import_path == "@openzeppelin/contracts/access/Ownable.sol"
    assert "openzeppelin" in gap.remedy


def test_resolution_lets_the_profiler_model_the_guard(tmp_path):
    _write(tmp_path, "src/Vault.sol", VAULT)

    without, _ = profile_tree(str(tmp_path), resolve_deps=False)
    assert without.statement_gaps >= 1  # onlyOwner cannot resolve

    _write(tmp_path, "lib/openzeppelin-contracts/contracts/access/Ownable.sol", OWNABLE)
    with_deps, _ = profile_tree(str(tmp_path))
    assert with_deps.statement_gaps == 0
    assert with_deps.resolved_dependencies >= 1


def test_a_vendored_tree_keeps_its_own_remappings(tmp_path):
    """A vendored tree (``src = "vendor/src"``, ``libs = ["vendor/lib"]``) keeps its
    remappings inside the vendored root. Reading only the outer root left every
    ``@scope/pkg/...`` import in the vendored source unresolved, so an inherited
    base read as a gap instead of resolving to the real code.
    """
    from blackheart.ingest.import_resolve import read_remappings

    (tmp_path / "foundry.toml").write_text(
        '[profile.default]\nsrc = "vendor/src"\nlibs = ["vendor/lib"]\n', encoding="utf-8")
    vendor = tmp_path / "vendor"
    (vendor / "src").mkdir(parents=True)
    (vendor / "lib" / "aave").mkdir(parents=True)
    (vendor / "remappings.txt").write_text("@aave/=lib/aave/\n", encoding="utf-8")

    remappings = dict(read_remappings(tmp_path))

    assert "@aave/" in remappings, remappings
    assert remappings["@aave/"].rstrip("/") == str((vendor / "lib" / "aave").resolve())


def test_a_subtree_path_finds_the_project_it_lives_in(tmp_path):
    """``model-gaps src/contracts`` must read the project's node_modules.

    Resolving ``lib``/``node_modules`` relative to the named directory reported
    32 dependency gaps on Fraxlend, whose 187 OpenZeppelin sources were on disk
    one level up; the profile then modelled 41/47 functions instead of 47/47.
    """
    from blackheart.ingest.import_resolve import discover_project_root, resolve_tree

    root = tmp_path / "proj"
    (root / "src" / "contracts").mkdir(parents=True)
    (root / "foundry.toml").write_text("[profile.default]\nsrc = 'src/contracts'\n")
    (root / "node_modules" / "@scope" / "pkg").mkdir(parents=True)
    (root / "node_modules" / "@scope" / "pkg" / "Base.sol").write_text(
        "pragma solidity ^0.8.0;\ncontract Base { function owner() public view returns (address) {} }\n")
    (root / "src" / "contracts" / "A.sol").write_text(
        "pragma solidity ^0.8.0;\nimport '@scope/pkg/Base.sol';\ncontract A is Base {}\n")

    assert discover_project_root(root / "src" / "contracts") == root.resolve()
    resolved, gaps = resolve_tree(str(root / "src" / "contracts"))
    assert "Base" in resolved
    assert not [gap for gap in gaps if "Base.sol" in str(gap.import_path)]
