"""Acceptance bar for the import resolver: real bases are read, missing ones named.

The scanner reads a tree's own contracts; the bases they inherit live under
``lib/`` and are skipped by the hygiene. ``resolve_tree`` follows each import into
``lib/`` through the project's remappings and reads the *real* dependency, so an
inherited guard or internal call resolves instead of reading as a gap -- and an
import that is not on disk becomes a named gap with the command that fetches it,
never a guessed contract.
"""
from __future__ import annotations

import json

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


def test_the_remedy_is_the_install_command_the_manifest_declares(tmp_path):
    """A generic "vendor it" sends an operator hunting; the manifest knows.

    The Morpheus reward path was unmodelled for one constant from
    ``@solarity/solidity-lib``. The tree declared the package and the exact
    version, so the gap could have said so and did not.
    """
    _write(tmp_path, "package.json", json.dumps({
        "dependencies": {"@solarity/solidity-lib": "2.5.9"}}))
    _write(tmp_path, "src/Vault.sol", """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@solarity/solidity-lib/utils/PRBMath.sol";
contract Vault { uint256 public x; }
""")

    _, gaps = resolve_tree(tmp_path)

    assert len(gaps) == 1
    assert gaps[0].remedy == (
        'npm install --ignore-scripts --no-save "@solarity/solidity-lib@2.5.9"')


def test_a_non_registry_spec_is_never_suggested_as_an_install(tmp_path):
    """An install that runs a remote checkout is a supply-chain decision.

    The repository this was found in declares ``@zksync/contracts`` as
    ``git+ssh://...``; npm refuses it, and the remedy must say why rather than
    print a command an operator would paste.
    """
    _write(tmp_path, "package.json", json.dumps({
        "dependencies": {"@zksync/contracts":
                         "git+ssh://git@github.com/matter-labs/era-contracts.git#446d"}}))
    _write(tmp_path, "src/Vault.sol", """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@zksync/contracts/bridge/L2StandardERC20.sol";
contract Vault { uint256 public x; }
""")

    _, gaps = resolve_tree(tmp_path)

    assert len(gaps) == 1
    assert "never installed automatically" in gaps[0].remedy
    assert "npm install" not in gaps[0].remedy


def test_a_registry_range_is_a_registry_spec(tmp_path):
    """``^1.19.3`` is what npm installs; only a remote-checkout spec is refused.

    The first cut of the remedy denied every spec that was not a bare version
    and so called six real npm ranges "git/url/file spec" -- a remedy that
    refuses a normal install is worse than no remedy.
    """
    _write(tmp_path, "package.json", json.dumps({
        "dependencies": {"@aave/core-v3": "^1.19.3"}}))
    _write(tmp_path, "src/Vault.sol", """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@aave/core-v3/contracts/interfaces/IPool.sol";
contract Vault { uint256 public x; }
""")

    _, gaps = resolve_tree(tmp_path)

    assert gaps[0].remedy == (
        'npm install --ignore-scripts --no-save "@aave/core-v3@^1.19.3"')


def test_a_subdirectory_profile_finds_the_root_dependency(tmp_path):
    """Vendored dependencies live at the project root, not beside the file.

    ``model-gaps contracts/spoke-pools`` reported 30 unresolved imports on a tree
    that had every dependency installed, because the lookup only searched the
    profiled directory. From the root the same tree resolved all but three.
    """
    _write(tmp_path, "node_modules/@openzeppelin/contracts/access/Ownable.sol", """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Ownable { address internal _owner; }
""")
    _write(tmp_path, "contracts/spoke/Vault.sol", """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@openzeppelin/contracts/access/Ownable.sol";
contract Vault is Ownable { uint256 public x; }
""")

    registry, gaps = resolve_tree(tmp_path / "contracts" / "spoke")

    assert "Ownable" in registry
    assert gaps == ()


def test_a_relative_import_never_resolves_outside_its_own_tree(tmp_path):
    """Inheriting an ancestor dependency root must not make ``../`` escape.

    The ancestor search adds ``lib``/``node_modules`` lookups only; a relative
    import stays relative to the importing file.
    """
    _write(tmp_path, "src/Outer.sol", """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Outer { uint256 public y; }
""")
    _write(tmp_path, "src/inner/Vault.sol", """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "../Missing.sol";
contract Vault { uint256 public x; }
""")

    _, gaps = resolve_tree(tmp_path / "src" / "inner")

    assert len(gaps) == 1
    assert gaps[0].import_path == "../Missing.sol"
