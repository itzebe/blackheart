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


#: Solidity's import syntax has five forms, and a real project uses whichever its
#: formatter picked. ``prettier-plugin-solidity`` defaults to single quotes, which
#: is what MNX, Uniswap, Aave and Morpho trees use, so a resolver that reads only
#: double-quoted imports reads *no* imports at all on a modern tree: every
#: inherited ``onlyOwner`` stays an unmodelled guard and the model reports an
#: honest but needless coverage gap.
_IMPORT_FORMS = {
    "bare single": "import '@openzeppelin/contracts/access/Ownable.sol';",
    "named single": "import {Ownable} from '@openzeppelin/contracts/access/Ownable.sol';",
    "named multiline": (
        "import {\n  Ownable\n} from '@openzeppelin/contracts/access/Ownable.sol';"),
    "star": "import * as OZ from '@openzeppelin/contracts/access/Ownable.sol';",
    "aliased": "import '@openzeppelin/contracts/access/Ownable.sol' as O;",
}


def test_every_import_form_is_read(tmp_path):
    import pytest

    from blackheart.ingest.import_resolve import _IMPORT_RE

    for label, line in _IMPORT_FORMS.items():
        assert _IMPORT_RE.findall(line) == [
            "@openzeppelin/contracts/access/Ownable.sol"], label


def test_a_single_quoted_tree_resolves_its_inherited_guard(tmp_path):
    """The same tree as ``test_resolution_lets_the_profiler_model_the_guard``,
    written the way a formatter writes it."""
    single_quoted = VAULT.replace('"', "'")
    _write(tmp_path, "src/Vault.sol", single_quoted)
    _write(tmp_path, "lib/openzeppelin-contracts/contracts/access/Ownable.sol",
           OWNABLE)

    registry, gaps = resolve_tree(tmp_path)

    assert "Ownable" in registry
    assert gaps == ()
    with_deps, _ = profile_tree(str(tmp_path))
    assert with_deps.statement_gaps == 0


_OWNABLE_WITH_HELPER = """pragma solidity ^0.8.24;
abstract contract Ownable {
    address private _owner;
    modifier onlyOwner() { _checkOwner(); _; }
    function _checkOwner() internal view { require(owner() == msg.sender, "owner"); }
    function owner() public view returns (address) { return _owner; }
    function transferOwnership(address) public virtual onlyOwner { }
}
"""

_VAULT_WITH_HELPER = """pragma solidity ^0.8.24;
import {Ownable} from '@openzeppelin/contracts/access/Ownable.sol';
contract Vault is Ownable {
    uint256 public total;
    function sweep() external onlyOwner { total = 1; }
}
"""


def test_a_declared_base_closes_the_guard_without_widening_the_operations(tmp_path):
    """``onlyOwner``'s body is ``_checkOwner()``, so resolving the modifier alone
    still leaves the guard unmodelled. The base's *internal* helper has to come
    with it -- and nothing else: an inherited ``transferOwnership`` is not one of
    this contract's operations, and adding it would change what the search
    explores and what the coverage ledger measures.
    """
    from blackheart.ingest.import_resolve import resolve_tree
    from blackheart.ingest.solidity import tree_registry
    from blackheart.ingest.synthesize import synthesize

    _write(tmp_path, "src/Vault.sol", _VAULT_WITH_HELPER)
    _write(tmp_path, "lib/openzeppelin-contracts/contracts/access/Ownable.sol",
           _OWNABLE_WITH_HELPER)

    deps, gaps = resolve_tree(tmp_path)
    assert "Ownable" in deps and gaps == ()

    from blackheart.ingest.solidity import scan_source

    surfaces = tree_registry(scan_source(_VAULT_WITH_HELPER, "src/Vault.sol"))
    _target, report = synthesize(surfaces["Vault"], registry=surfaces,
                                 constants=deps)

    assert not any("onlyOwner" in note for note in report.unmodelled_statements)
    assert not any("_checkOwner" in note for note in report.unmodelled_statements)
    assert "sweep" in report.modelled_ops
    assert "transferOwnership" not in report.modelled_ops
