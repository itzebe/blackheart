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
