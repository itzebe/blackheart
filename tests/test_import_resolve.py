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


def test_a_project_root_remapping_applies_to_a_subdirectory_scan(tmp_path):
    """Solidity in ``contracts/`` with ``remappings.txt`` at the project root.

    Pointing the resolver at the subdirectory read no remappings at all, so every
    remapped dependency stayed unresolved even with the package on disk (measured
    on ``across-protocol/contracts``, where the manifest is one level up).
    """
    from blackheart.ingest.import_resolve import resolve_dependencies

    (tmp_path / "remappings.txt").write_text("oz/=deps/oz/\n", encoding="utf-8")
    _write(tmp_path, "contracts/TransferProxy.sol",
           'pragma solidity ^0.8.24;\nimport "oz/token/IERC20.sol";\ncontract TransferProxy {}\n')
    _write(tmp_path, "deps/oz/token/IERC20.sol", "pragma solidity ^0.8.24;\ninterface IERC20 {}\n")

    registry, gaps = resolve_dependencies(tmp_path / "contracts", ["TransferProxy.sol"])

    assert gaps == (), [gap.to_dict() for gap in gaps]
    assert "IERC20" in registry


def test_a_path_shaped_import_resolves_from_the_project_root(tmp_path):
    """``import "contracts/external/.../X.sol"`` is written relative to the root.

    Joining it to the scan path produced ``contracts/contracts/external/...`` and a
    named gap for a file that is on disk.
    """
    from blackheart.ingest.import_resolve import resolve_dependencies

    (tmp_path / "foundry.toml").write_text('[profile.default]\nsrc = "contracts"\n', encoding="utf-8")
    _write(tmp_path, "contracts/A.sol",
           'pragma solidity ^0.8.24;\nimport "contracts/external/lib/B.sol";\ncontract A {}\n')
    _write(tmp_path, "contracts/external/lib/B.sol",
           "pragma solidity ^0.8.24;\ncontract B {}\n")

    registry, gaps = resolve_dependencies(tmp_path / "contracts", ["A.sol"])

    assert gaps == (), [gap.to_dict() for gap in gaps]
    assert "B" in registry
