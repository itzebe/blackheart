"""The contract a tree's own deployment configuration deploys.

Nothing in Solidity says which contract a program deployed, so the model can be
spent on a base class or a mock. These tests pin the reader to real
configuration shapes (a Foundry broadcast record, a Foundry script, a Hardhat
ignition module, a `deployments/` directory), pin it to name the file and line
it read, and pin it to choose the implementation over a fully modelled base.
"""

from __future__ import annotations

import json

from blackheart.ingest.deployment_config import (
    read_deployment_config,
    selection_hint,
)
from blackheart.recruit.run import choose_contract

BROADCAST = {
    "transactions": [
        {"contractName": "Bridge", "transactionType": "CREATE"},
        {"contractName": "ERC1967Proxy", "transactionType": "CREATE"},
        {"contractName": "NotDeployed", "transactionType": "CALL"},
    ]
}

SCRIPT = """
import {Script} from "forge-std/Script.sol";

contract DeployBridge is Script {
    function run() external {
        vm.startBroadcast();
        Bridge bridge = new Bridge(address(0x1), address(0x2));
        new ERC1967Proxy(address(bridge), "");
        vm.stopBroadcast();
    }
}
"""

IGNITION = """
import { buildModule } from "@nomicfoundation/hardhat-ignition/modules";

export default buildModule("Vault", (m) => {
  const token = m.contract("VaultToken", []);
  const vault = m.contract("Vault", [token]);
  return { vault };
});
"""

HARDHAT_SCRIPT = """
const { ethers } = require("hardhat");

async function main() {
  const Factory = await ethers.getContractFactory("LendingMarket");
  const market = await Factory.deploy();
  await market.waitForDeployment();
}
"""


def _tree(tmp_path):
    (tmp_path / "broadcast" / "Deploy.s.sol" / "1").mkdir(parents=True)
    (tmp_path / "broadcast" / "Deploy.s.sol" / "1" / "run-latest.json").write_text(
        json.dumps(BROADCAST), encoding="utf-8")
    (tmp_path / "script").mkdir()
    (tmp_path / "script" / "Deploy.s.sol").write_text(SCRIPT, encoding="utf-8")
    return tmp_path


def test_a_broadcast_record_names_what_actually_ran(tmp_path):
    config = read_deployment_config(_tree(tmp_path))
    assert config.found
    names = config.ranked()
    assert names[0] == "Bridge"
    # A proxy is a deployment, not the implementation to model.
    assert "ERC1967Proxy" not in names
    # A CALL in the record is not a deployment.
    assert "NotDeployed" not in names
    evidence = [n.to_dict() for n in config.names if n.source == "broadcast"]
    assert evidence[0]["path"].endswith("run-latest.json")


def test_a_foundry_script_names_the_implementation_behind_its_proxy(tmp_path):
    (tmp_path / "script").mkdir()
    (tmp_path / "script" / "Deploy.s.sol").write_text(SCRIPT, encoding="utf-8")
    config = read_deployment_config(tmp_path)
    bridge = next(n for n in config.names if n.name == "Bridge")
    assert bridge.source == "foundry-script"
    assert bridge.path == "script/Deploy.s.sol"
    assert bridge.line == 7, "the line is the evidence, so it must be real"
    assert bridge.proxy == "ERC1967Proxy"


def test_an_ignition_module_and_a_deploy_script_are_both_read(tmp_path):
    (tmp_path / "ignition" / "modules").mkdir(parents=True)
    (tmp_path / "ignition" / "modules" / "Vault.ts").write_text(IGNITION,
                                                                encoding="utf-8")
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "deploy.ts").write_text(HARDHAT_SCRIPT,
                                                    encoding="utf-8")
    config = read_deployment_config(tmp_path)
    assert config.ranked()[:3] == ["VaultToken", "Vault", "LendingMarket"]
    sources = {n.name: n.source for n in config.names}
    assert sources["Vault"] == "hardhat-ignition"
    assert sources["LendingMarket"] == "hardhat-script"


def test_a_deployments_directory_names_each_deployed_contract(tmp_path):
    (tmp_path / "deployments" / "mainnet").mkdir(parents=True)
    for name in ("Vault", "VaultToken"):
        (tmp_path / "deployments" / "mainnet" / f"{name}.json").write_text(
            json.dumps({"address": "0x0"}), encoding="utf-8")
    config = read_deployment_config(tmp_path)
    assert set(config.ranked()) == {"Vault", "VaultToken"}
    assert all(n.source == "hardhat-deploy" for n in config.names)


def test_a_tree_with_no_deployment_configuration_says_so(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Bridge.sol").write_text("contract Bridge {}",
                                                 encoding="utf-8")
    config = read_deployment_config(tmp_path)
    assert not config.found
    assert "no deployment configuration" in config.gaps[0]
    hint = selection_hint(tmp_path, ["Bridge"])
    assert hint["found"] is False
    assert hint["chosen"] == "", "an absent configuration must not guess"


def test_the_implementation_beats_a_fully_modelled_base_class(tmp_path):
    """The measured failure: fit alone picked the OpenZeppelin base."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Base.sol").write_text(
        """
contract ERC20Base {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}
""", encoding="utf-8")
    (tmp_path / "src" / "Bridge.sol").write_text(
        """
interface IToken { function transfer(address, uint256) external returns (bool); }

contract Bridge {
    IToken public token;
    mapping(address => uint256) public locked;
    constructor(address t) { token = IToken(t); }
    function deposit(uint256 amount) external {
        token.transfer(address(this), amount);
        locked[msg.sender] += amount;
    }
    function release(address to, uint256 amount) external {
        require(locked[msg.sender] >= amount, "no claim");
        token.transfer(to, amount);
    }
}
""", encoding="utf-8")
    (tmp_path / "script").mkdir()
    (tmp_path / "script" / "Deploy.s.sol").write_text(
        "contract D is Script { function run() external { new Bridge(address(1)); } }",
        encoding="utf-8")

    ranking = choose_contract(tmp_path)
    assert ranking["deployment"]["found"] is True
    assert ranking["deployment"]["chosen"] == "Bridge"
    assert ranking["rows"][0]["contract"] == "Bridge", ranking["rows"]
    assert ranking["rows"][0]["deployed"] is True
    assert any(row["contract"] == "ERC20Base" and not row["deployed"]
               for row in ranking["rows"])


def test_an_unreadable_record_is_a_gap_not_a_crash(tmp_path):
    (tmp_path / "broadcast" / "Deploy.s.sol" / "1").mkdir(parents=True)
    (tmp_path / "broadcast" / "Deploy.s.sol" / "1" / "run-latest.json").write_text(
        "{not json", encoding="utf-8")
    config = read_deployment_config(tmp_path)
    assert not config.found
    assert any("run-latest.json" in gap for gap in config.gaps)


def test_a_value_moving_contract_beats_a_fully_modelled_base_without_a_deployment(tmp_path):
    """With no deployment config, the money-moving contract must win.

    ``MathBase`` models fully (share 1.0) and holds no value; ``ValueVault``
    holds balances and a supply and moves them, but one function defeats the
    model. Ranking by fit alone would pick the base -- the failure AGENTS.md
    records. The value-moving surface ranks first, and model fit is the last
    tie-break.
    """
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Math.sol").write_text(
        """
contract MathBase {
    uint256 public constant SCALE = 1e18;
    function add(uint256 a, uint256 b) external pure returns (uint256) {
        return a + b;
    }
    function mul(uint256 a, uint256 b) external pure returns (uint256) {
        return a * b;
    }
}
""", encoding="utf-8")
    (tmp_path / "src" / "Vault.sol").write_text(
        """
contract ValueVault {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    function deposit(uint256 amount) external payable {
        balances[msg.sender] += amount;
        totalSupply += amount;
    }
    function withdraw(uint256 amount) external {
        assembly { let x := sload(0) }
        balances[msg.sender] -= amount;
        totalSupply -= amount;
    }
}
""", encoding="utf-8")

    ranking = choose_contract(tmp_path)
    rows = ranking["rows"]
    assert rows[0]["contract"] == "ValueVault", rows
    assert rows[0]["value_moving"] > next(
        r["value_moving"] for r in rows if r["contract"] == "MathBase")
    # The base is still the better-modelled contract, so fit alone would differ.
    assert next(r["share"] for r in rows if r["contract"] == "MathBase") > \
        next(r["share"] for r in rows if r["contract"] == "ValueVault")
