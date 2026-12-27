"""The generator must copy a project's dependency tree and call an initializer."""

import shutil
from pathlib import Path

import pytest

from blackheart.control import load_source_tree
from blackheart.engines.harnessgen import (
    generate_harness,
    write_harness,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/upgradeable"


def test_openzeppelin_dependency_and_initializer_are_resolved(tmp_path: Path) -> None:
    project = tmp_path / "project"
    shutil.copytree(FIXTURE, project)
    plan = generate_harness(
        load_source_tree(project), "VulnerableUpgradeableVault",
        project_root=project,
    )
    assert plan.template == "erc4626:attacker-profit"
    assert "vault = new VulnerableUpgradeableVault();" in plan.solidity
    assert "vault.initialize(asset, address(this));" in plan.solidity

    out = tmp_path / "out"
    write_harness(plan, out, project_root=project)
    assert (out / "lib/openzeppelin/contracts/token/ERC20/ERC20.sol").is_file()
    assert (out / "remappings.txt").is_file()
    assert 'solc = "0.8.28"' in (out / "foundry.toml").read_text()


def test_the_real_aave_tree_resolves_its_openzeppelin_dependency() -> None:
    vendor = ROOT / "harnesses/twyne-aave-wrapper/vendor"
    if not vendor.is_dir():
        pytest.skip("the vendored Aave tree is not checked out")
    plan = generate_harness(
        load_source_tree(vendor), "AaveV3ATokenWrapper", project_root=vendor)
    assert plan.template == "aave:stata-wrapper"
    assert "ERC1967Proxy.sol" in plan.solidity
