"""A tree's imports are a declaration source, never a target.

Three defects this file pins, all of them the same mistake in different
clothes -- reading a *declaration* as part of the surface:

1. the model builder's raw ``rglob`` read ``dependencies/`` and ``lib/`` too, so
   a Foundry project's OpenZeppelin bases were composed as targets of the
   protocol (hundreds of contracts, a 335 s model build, and a dependency's own
   behaviour attributed to the target);
2. an imported base was not read at all, so ``onlyOwner`` resolved to nothing and
   an inherited ``owner`` slot did not exist in the model;
3. an interface declaration shadowed the concrete base that implements the same
   signature (``EthosRewards is IEthosRewards, AccessControlV2`` took the
   interface's empty ``hasRole``).

The acceptance bar is that the base is *read* and *not composed*.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.source_model import derive_model_target
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

_VAULT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Ownable} from "../lib/Ownable.sol";
import {IVault} from "./IVault.sol";

contract Vault is IVault, Ownable {
  mapping(address => uint256) public balances;
  uint256 public fee;

  function deposit() external payable override {
    balances[msg.sender] += msg.value;
  }

  function setFee(uint256 f) external onlyOwner {
    fee = f;
  }
}
"""

_INTERFACE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IVault {
  function deposit() external payable;
}
"""

_OWNABLE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Ownable {
  address public owner;

  modifier onlyOwner() {
    require(msg.sender == owner, "not owner");
    _;
  }
}
"""

_HARNESS = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Vault} from "../src/Vault.sol";

contract VaultTest {
  function testDeposit() external {
    Vault v = new Vault();
    v.deposit();
  }
}
"""


def _tree(root: Path) -> Path:
    (root / "src").mkdir(parents=True)
    (root / "lib").mkdir(parents=True)
    (root / "test").mkdir(parents=True)
    (root / "dependencies").mkdir(parents=True)
    (root / "src" / "Vault.sol").write_text(_VAULT)
    (root / "src" / "IVault.sol").write_text(_INTERFACE)
    (root / "lib" / "Ownable.sol").write_text(_OWNABLE)
    (root / "test" / "Vault.t.sol").write_text(_HARNESS)
    (root / "dependencies" / "Sneaky.sol").write_text(
        "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n"
        "contract Sneaky { function drain() external {} }\n")
    return root


def test_a_vendored_base_is_read_and_not_composed(tmp_path):
    model = derive_model_target(str(_tree(tmp_path)), contract="Vault")

    assert "Vault" in model.target.targets
    # The imported base is a declaration source: its member is in the model...
    assert "owner" in model.target.targets["Vault"].contract.state_vars
    # ...and it is not a target of the protocol.
    assert "Ownable" not in model.target.targets
    assert "Sneaky" not in model.target.targets


def test_the_model_builder_does_not_read_dependencies_or_harness_trees(tmp_path):
    model = derive_model_target(str(_tree(tmp_path)), contract="Vault")

    assert set(model.target.targets) == {"Vault", "IVault"}


def test_an_imported_base_closes_the_guard(tmp_path):
    """``onlyOwner`` must resolve: the operation is guarded, not unmodelled."""
    from blackheart.ingest.import_resolve import resolve_tree

    root = _tree(tmp_path)
    surfaces = {}
    for path in sorted(root.rglob("*.sol")):
        rel = str(path.relative_to(root))
        if rel.startswith(("lib/", "dependencies/", "test/")):
            continue
        for surface in scan_source(path.read_text(), rel):
            surfaces.setdefault(surface.name, surface)
    declarations, _gaps = resolve_tree(str(root))
    target, report = build_protocol(
        surfaces, infer_links=True, name="Vault", roots=("Vault",),
        declarations=declarations)

    assert "Ownable" not in target.targets
    assert "owner" in target.targets["Vault"].contract.state_vars
    # The guard is read against the inherited slot instead of being an
    # unresolved identifier that refused the operation.
    assert "setFee" in report.contracts["Vault"].modelled_ops
    model = target.targets["Vault"].op_model("setFee")
    assert model is not None and model.guards, model


def test_an_interface_declaration_does_not_shadow_an_implemented_base():
    interface = scan_source(
        "interface IThing { function ping() external; }", "IThing.sol")[0]
    base = scan_source(
        "contract Impl { uint256 public count; "
        "function ping() external { count += 1; } }", "Impl.sol")[0]
    derived = scan_source(
        "contract Thing is IThing, Impl { }", "Thing.sol")[0]

    target, report = synthesize(
        derived, registry={s.name: s for s in (interface, base, derived)})

    assert "ping" in report.modelled_ops, report.unmodelled_ops


_REMAPPED = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Ownable} from "@dep/Ownable.sol";

contract Sealed is Ownable {
  uint256 public fee;

  function setFee(uint256 f) external onlyOwner {
    fee = f;
  }
}
"""

_REMAPPED_BASE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Ownable {
  address public owner;

  modifier onlyOwner() {
    require(msg.sender == owner, "not owner");
    _;
  }
}
"""


def _remapped_tree(root: Path) -> Path:
    # A base under lib/ named through a *remapping*, not a relative path: the
    # hygiene loader skips lib/, so only the target's own import closure finds it.
    (root / "src").mkdir(parents=True)
    (root / "lib" / "dep" / "src").mkdir(parents=True)
    (root / "remappings.txt").write_text("@dep/=lib/dep/src/\n")
    (root / "src" / "Sealed.sol").write_text(_REMAPPED)
    (root / "lib" / "dep" / "src" / "Ownable.sol").write_text(_REMAPPED_BASE)
    return root


def test_a_remapped_vendored_base_resolves_in_the_single_contract_model(tmp_path):
    """The single-contract pipeline must read the target's own import closure.

    A base imported through a remapping (``@openzeppelin/...`` -> ``lib/...``) is
    not under the screened tree, so without resolving the closure its modifier
    body is unreadable and every ``onlyOwner`` operation is a gap. The fix merges
    the target's closure so the inherited guard resolves -- while the dependency
    stays a declaration source, never a target.
    """
    from blackheart.control import load_source_tree
    from blackheart.ingest.model_gap import _scan_registry
    from blackheart.ingest.synthesize import resolve_imports, synthesize
    from blackheart.pipeline import _contract_registry, _import_closure_registry

    root = _remapped_tree(tmp_path)
    files = load_source_tree(str(root), suffixes=(".sol",))
    contracts = list(_scan_registry(files).values())
    contract = next(c for c in contracts if c.name == "Sealed")
    assert contract.path == "src/Sealed.sol"

    registry = _contract_registry(contracts)
    registry.update(resolve_imports(contract, contracts))
    # Without the closure the base is unreadable: onlyOwner is a named gap.
    bare, _ = synthesize(contract, registry=dict(registry))
    assert not bare._op_models["setFee"].modelled

    closure = _import_closure_registry(str(root), contract)
    assert "Ownable" in closure
    for name, surface in closure.items():
        registry.setdefault(name, surface)
    target, _ = synthesize(contract, registry=registry)
    op = target._op_models["setFee"]
    assert op.modelled, op.unmodelled
    assert op.guards, "the inherited onlyOwner guard must be read"
    # A declaration source, not a composed target: one contract, with the base's
    # state merged in (``owner``) rather than Ownable standing as its own target.
    assert target.name == "ingest:Sealed"
    assert "owner" in target.contract.state_vars


_REMAPPED_IERC20 = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
  function totalSupply() external view returns (uint256);
  function balanceOf(address a) external view returns (uint256);
}
"""

_REMAPPED_ERC20 = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {IERC20} from "./IERC20.sol";

contract ERC20 is IERC20 {
  mapping(address => uint256) internal _balances;
  uint256 internal _totalSupply;

  function totalSupply() public view returns (uint256) { return _totalSupply; }
  function balanceOf(address a) public view returns (uint256) { return _balances[a]; }

  function _mint(address to, uint256 a) internal {
    _totalSupply += a;
    _balances[to] += a;
  }
}
"""

_REMAPPED_VAULT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ERC20} from "@oz/ERC20.sol";

contract Vault is ERC20 {
  function mint(uint256 a) external { _mint(msg.sender, a); }
}
"""


def test_a_remapped_erc20_base_does_not_gain_a_phantom_total_supply(tmp_path):
    """The token-assumption must not compose a duplicate ERC20 beside the real base.

    A phantom ``totalSupply`` state variable beside the real ``_totalSupply`` slot
    made the conservation invariant read the wrong key and report a break on every
    mint -- a false positive, which is worse than a gap. Merging the import closure
    before the assumption makes the real base present, so nothing is composed and
    ``_mint`` moves balance and supply together.
    """
    from blackheart.control import load_source_tree
    from blackheart.ingest.model_gap import _scan_registry
    from blackheart.ingest.synthesize import resolve_imports, synthesize
    from blackheart.ingest.token_interface import assume_referenced_erc20
    from blackheart.pipeline import _contract_registry, _import_closure_registry

    (tmp_path / "src").mkdir()
    (tmp_path / "lib" / "oz" / "src").mkdir(parents=True)
    (tmp_path / "remappings.txt").write_text("@oz/=lib/oz/src/\n")
    (tmp_path / "lib" / "oz" / "src" / "IERC20.sol").write_text(_REMAPPED_IERC20)
    (tmp_path / "lib" / "oz" / "src" / "ERC20.sol").write_text(_REMAPPED_ERC20)
    (tmp_path / "src" / "Vault.sol").write_text(_REMAPPED_VAULT)

    files = load_source_tree(str(tmp_path), suffixes=(".sol",))
    contracts = list(_scan_registry(files).values())
    contract = next(c for c in contracts if c.name == "Vault")
    registry = _contract_registry(contracts)
    for name, surface in _import_closure_registry(str(tmp_path), contract).items():
        registry.setdefault(name, surface)
    # The real ERC20/IERC20 is present, so the token-assumption composes nothing.
    _, _notes, assumed = assume_referenced_erc20(registry)
    assert not assumed, assumed
    registry.update(resolve_imports(contract, contracts))

    target, _ = synthesize(contract, registry=registry)
    state = target.reset()
    assert "totalSupply" not in state       # no phantom getter slot
    assert "_totalSupply" in state
    assert target.step(state, "mint", "attacker", {"a": 100})
    assert state["_balances"]["attacker"] == 100
    assert state["_totalSupply"] == 100      # balance and supply move together
