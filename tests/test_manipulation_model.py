"""The source-derived manipulation model: model a protocol, run it, let the control decide.

Load-bearing properties:

- a vulnerable vault is modelled from its own source and the primitive is PROFITABLE;
- the guarded twin is UNPROFITABLE under the same primitive, so the verdict is LEAD;
- the target's defences (virtual shares, min-shares) are read from source, not assumed;
- a stored asset total is NOT_APPLICABLE, a plain token is UNMODELLED, a missing
  parameter is INCOMPLETE -- never guessed;
- a tree with two venue contracts is refused as ambiguous, never guessed.
"""

from __future__ import annotations

import json
from pathlib import Path

from blackheart.manipulation.model import (
    CONTROL_ALSO_VULNERABLE,
    INCOMPLETE,
    LEAD,
    LEAD_UNCONTROLLED,
    NO_LEAD,
    NOT_APPLICABLE,
    UNMODELLED,
    ModelTarget,
    model_source,
    parse_declared,
    run_model,
    run_target,
)
from blackheart.manipulation.sandbox import (
    PROFITABLE,
    UNPROFITABLE,
    Scenario,
    Step,
    run_scenario,
)

ROOT = Path(__file__).resolve().parents[1]
VULNERABLE = ROOT / "harnesses/erc4626/src/VulnerableVault.sol"
SAFE = ROOT / "harnesses/erc4626/src/SafeVault.sol"


def _write(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


def test_the_vulnerable_vault_is_modelled_from_its_own_source():
    result = run_model(str(VULNERABLE))
    assert result.target.target.protocol_class == "erc4626"
    assert result.target.status == PROFITABLE
    assert result.verdict == LEAD_UNCONTROLLED


def test_the_guarded_twin_rejects_the_same_primitive():
    result = run_model(str(VULNERABLE), control_source=str(SAFE))
    assert result.target.status == PROFITABLE
    assert result.control is not None
    assert result.control.status == UNPROFITABLE
    assert result.verdict == LEAD


def test_the_safe_vault_alone_is_not_a_lead():
    result = run_model(str(SAFE))
    assert result.target.status == UNPROFITABLE
    assert result.verdict == NO_LEAD


def test_the_defences_are_read_from_source_not_assumed():
    target = model_source(str(SAFE))
    names = {p.name for p in target.parameters}
    assert {"virtual_shares", "virtual_assets", "min_shares"} <= names
    assert {"virtual-shares", "virtual-assets", "min-shares"} <= set(target.defenses)


def test_a_stored_asset_total_is_not_applicable(tmp_path):
    source = _write(tmp_path, "StoredVault.sol", """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract StoredVault {
    uint256 private _totalAssets;
    uint256 public totalSupply;
    function totalAssets() public view returns (uint256) { return _totalAssets; }
    function convertToShares(uint256 a) public view returns (uint256) {
        return totalSupply == 0 ? a : a * totalSupply / totalAssets();
    }
    function convertToAssets(uint256 s) public view returns (uint256) {
        return totalSupply == 0 ? s : s * totalAssets() / totalSupply;
    }
    function deposit(uint256 a) external { _totalAssets += a; totalSupply += a; }
    function withdraw(uint256 s) external { _totalAssets -= s; totalSupply -= s; }
}
""")
    result = run_model(str(source))
    assert result.target.status == NOT_APPLICABLE
    assert result.verdict == NOT_APPLICABLE


def test_a_plain_token_is_unmodelled(tmp_path):
    source = _write(tmp_path, "Token.sol", """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Token {
    mapping(address => uint256) public balanceOf;
    function transfer(address to, uint256 amount) external returns (bool) { return true; }
}
""")
    result = run_model(str(source))
    assert result.verdict == UNMODELLED


def test_a_missing_parameter_is_incomplete_not_guessed():
    run = run_target(ModelTarget("Half", "half.sol", "erc4626", missing=("totalAssets",)))
    assert run.status == INCOMPLETE
    assert "totalAssets" in run.detail


def test_a_control_that_is_also_vulnerable_is_not_a_lead():
    result = run_model(str(VULNERABLE), control_source=str(VULNERABLE))
    assert result.verdict == CONTROL_ALSO_VULNERABLE


def test_an_ambiguous_tree_is_refused():
    result = run_model(str(ROOT / "harnesses/erc4626/src"))
    assert result.verdict == UNMODELLED
    assert "ambiguous" in result.target.detail


def test_a_tree_with_two_venue_classes_is_refused(tmp_path):
    _write(tmp_path, "Vault.sol", """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Vault {
    uint256 public totalSupply;
    function totalAssets() public view returns (uint256) { return 0; }
    function convertToShares(uint256 a) public view returns (uint256) { return a; }
    function deposit(uint256 a) external { totalSupply += a; }
    function withdraw(uint256 a) external { totalSupply -= a; }
}
""")
    _write(tmp_path, "Pool.sol", """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Pool {
    uint256 public reserve0 = 1e24;
    uint256 public reserve1 = 1e24;
    uint256 public constant FEE_BPS = 30;
    function getReserves() external view returns (uint256, uint256) { return (reserve0, reserve1); }
    function swap(uint256 amount, bool xForY) external { }
}
""")
    result = run_model(str(tmp_path))
    assert result.verdict == UNMODELLED
    assert "ambiguous venue classes" in result.target.detail


def test_the_sandbox_models_virtual_shares_and_min_shares():
    def scenario(virtual_shares=0, virtual_assets=0, min_shares=0):
        return Scenario(
            venue="erc4626",
            state={"asset": "asset", "total_assets": 0, "total_shares": 0,
                   "virtual_shares": virtual_shares, "virtual_assets": virtual_assets,
                   "min_shares": min_shares},
            holdings={"asset": 10**19 + 1}, prices={"asset": 1},
            steps=(Step("deposit", {"amount": 1}), Step("donate", {"amount": 10**19}),
                   Step("victim_deposit", {"amount": 10**19}), Step("redeem", {})),
        )

    assert run_scenario(scenario()).verdict == PROFITABLE
    assert run_scenario(scenario(10**18, 1, 1)).verdict == UNPROFITABLE


def test_a_constant_product_pool_is_modelled_from_its_own_reserves(tmp_path):
    source = _write(tmp_path, "Pool.sol", """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Pool {
    uint256 public reserve0 = 1000000e18;
    uint256 public reserve1 = 1000000e18;
    uint256 public constant FEE_BPS = 30;
    function getReserves() external view returns (uint256, uint256) {
        return (reserve0, reserve1);
    }
    function swap(uint256 amount, bool xForY) external returns (uint256) {
        if (xForY) { reserve0 += amount; reserve1 -= amount; }
        else { reserve1 += amount; reserve0 -= amount; }
        return amount;
    }
}
""")
    result = run_model(str(source))
    assert result.target.target.protocol_class == "constant_product"
    assert result.target.status == PROFITABLE
    assert result.verdict == LEAD_UNCONTROLLED


def test_a_pool_without_declared_reserves_is_incomplete(tmp_path):
    source = _write(tmp_path, "Pool.sol", """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Pool {
    uint256 public reserve0;
    uint256 public reserve1;
    function getReserves() external view returns (uint256, uint256) {
        return (reserve0, reserve1);
    }
    function swap(uint256 amount, bool xForY) external { }
}
""")
    result = run_model(str(source))
    assert result.verdict == INCOMPLETE


LENDING_MARKET = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IOracle { function price(address a) external view returns (uint256); }
contract Market {
    uint256 public constant LTV_BPS = 5_000;
    IOracle public immutable oracle;
    mapping(address => uint256) public collateralOf;
    mapping(address => uint256) public debtOf;
    constructor(IOracle o) { oracle = o; }
    function depositCollateral(uint256 a) external { collateralOf[msg.sender] += a; }
    function borrow(uint256 a) external {
        uint256 v = collateralOf[msg.sender] * oracle.price(address(0)) / 1e18;
        require(debtOf[msg.sender] + a <= v * LTV_BPS / 10_000, "undercollateralised");
        debtOf[msg.sender] += a;
    }
}
"""

SPOT_ORACLE = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract SpotOracle {
    uint256 public reserve0 = 1e20;
    uint256 public reserve1 = 1e20;
    function price(address) external view returns (uint256) {
        return reserve1 * 1e18 / reserve0;
    }
}
"""

FIXED_ORACLE = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract FixedOracle {
    uint256 public twap = 1e18;
    function price(address) external view returns (uint256) { return twap; }
}
"""


def _lending_tree(root: Path, name: str, oracle: str) -> Path:
    tree = root / name
    tree.mkdir()
    (tree / "Market.sol").write_text(LENDING_MARKET, encoding="utf-8")
    (tree / "Oracle.sol").write_text(oracle, encoding="utf-8")
    return tree


def test_a_spot_oracle_market_is_modelled_and_the_fixed_control_rejects(tmp_path):
    target = _lending_tree(tmp_path, "target", SPOT_ORACLE)
    control = _lending_tree(tmp_path, "control", FIXED_ORACLE)
    result = run_model(str(target), control_source=str(control))
    assert result.target.target.protocol_class == "lending"
    assert result.target.status == PROFITABLE
    assert result.control is not None
    assert result.control.status == UNPROFITABLE
    assert result.verdict == LEAD


def test_a_fixed_oracle_market_alone_is_not_a_lead(tmp_path):
    fixed = _lending_tree(tmp_path, "fixed", FIXED_ORACLE)
    result = run_model(str(fixed))
    assert result.target.status == UNPROFITABLE
    assert result.verdict == NO_LEAD


def test_an_ambiguous_oracle_set_is_incomplete(tmp_path):
    tree = tmp_path / "both"
    tree.mkdir()
    (tree / "Market.sol").write_text(LENDING_MARKET, encoding="utf-8")
    (tree / "Spot.sol").write_text(SPOT_ORACLE, encoding="utf-8")
    (tree / "Fixed.sol").write_text(FIXED_ORACLE, encoding="utf-8")
    result = run_model(str(tree))
    assert result.verdict == INCOMPLETE
    assert "oracle" in result.target.detail


def test_the_protocol_pipeline_attaches_models_to_the_manipulation_stage():
    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    result = run_source_pipeline(PipelineConfig(
        source_path=str(ROOT / "harnesses/erc4626/src"),
        protocol=True,
        max_depth=2,
        manipulation=True,
    ))
    models = result.manipulation.get("models")
    assert models, "the pipeline dropped the manipulation models"
    by_contract = {m["target"]["target"]["contract"]: m for m in models}
    assert by_contract["VulnerableVault"]["target"]["status"] == PROFITABLE
    assert by_contract["SafeVault"]["target"]["status"] == UNPROFITABLE


def test_the_single_contract_pipeline_attaches_its_model(tmp_path):
    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    (tmp_path / "SimpleVault.sol").write_text("""
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract SimpleVault {
    uint256 public totalSupply;
    uint256 private _assets;
    function totalAssets() public view returns (uint256) { return _assets; }
    function convertToShares(uint256 a) public view returns (uint256) {
        return totalSupply == 0 ? a : a * totalSupply / totalAssets();
    }
    function deposit(uint256 a) external { _assets += a; totalSupply += a; }
    function withdraw(uint256 a) external { _assets -= a; totalSupply -= a; }
}
""", encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(tmp_path), contract_name="SimpleVault",
        max_depth=2, manipulation=True))
    model = result.manipulation.get("model")
    assert model is not None, "the single-contract pipeline dropped its model"
    assert model["target"]["status"] == NOT_APPLICABLE


def test_the_cli_prints_a_lead_and_exits_zero(capsys):
    from blackheart.cli import main

    code = main(["manipulation", "model", "--source", str(VULNERABLE),
                 "--control-source", str(SAFE), "--json"])
    assert code == 0
    out = capsys.readouterr().out
    assert '"verdict": "LEAD"' in out
    assert '"status": "PROFITABLE"' in out
    assert '"status": "UNPROFITABLE"' in out


def test_the_control_contract_selects_the_twin_in_a_shared_tree(capsys):
    from blackheart.cli import main

    code = main(["manipulation", "model", "--source", str(VULNERABLE),
                 "--control-source", str(ROOT / "harnesses/erc4626/src"),
                 "--control-contract", "SafeVault", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["control"]["target"]["contract"] == "SafeVault"
    assert payload["control"]["status"] == "UNPROFITABLE"
    assert payload["verdict"] == "LEAD"


def test_the_protocol_pipeline_uses_the_control_to_reach_a_lead():
    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    result = run_source_pipeline(PipelineConfig(
        source_path=str(ROOT / "harnesses/erc4626/src"),
        protocol=True,
        control_source=str(ROOT / "harnesses/erc4626/src/SafeVault.sol"),
        control_contract="SafeVault",
        max_depth=2,
        manipulation=True,
    ))
    models = {m["target"]["target"]["contract"]: m for m in result.manipulation["models"]}
    assert models["VulnerableVault"]["target"]["status"] == PROFITABLE
    assert models["VulnerableVault"]["control"]["status"] == UNPROFITABLE
    assert models["VulnerableVault"]["verdict"] == LEAD


THIN_BOOK = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Book {
    uint256[] public askPrices = [100, 101, 102];
    uint256[] public askSizes = [10, 10, 10];
    uint256[] public bidPrices = [99, 98, 97];
    uint256[] public bidSizes = [10, 10, 10];
    function market_buy(uint256 amount) external { }
    function market_sell(uint256 amount) external { }
}
"""

DEEP_BOOK = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Book {
    uint256[] public askPrices = [100, 100, 100, 100, 100];
    uint256[] public askSizes = [10, 10, 10, 10, 10];
    uint256[] public bidPrices = [99, 98, 97];
    uint256[] public bidSizes = [10, 10, 10];
    function market_buy(uint256 amount) external { }
    function market_sell(uint256 amount) external { }
}
"""


def test_a_front_run_is_modelled_and_the_deep_book_control_rejects(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "Book.sol").write_text(THIN_BOOK, encoding="utf-8")
    control = tmp_path / "control"
    control.mkdir()
    (control / "Book.sol").write_text(DEEP_BOOK, encoding="utf-8")
    result = run_model(str(target), control_source=str(control))
    assert result.target.target.protocol_class == "orderbook"
    assert result.target.status == PROFITABLE
    assert result.control is not None
    assert result.control.status == UNPROFITABLE
    assert result.verdict == LEAD


def test_an_orderbook_without_declared_levels_is_incomplete(tmp_path):
    (tmp_path / "Book.sol").write_text(
        "pragma solidity ^0.8.20;\n"
        "contract Book {\n"
        "    mapping(uint256 => uint256) public asks;\n"
        "    mapping(uint256 => uint256) public bids;\n"
        "    function market_buy(uint256 a) external { }\n"
        "    function market_sell(uint256 a) external { }\n"
        "}\n",
        encoding="utf-8")
    result = run_model(str(tmp_path))
    assert result.target.target.protocol_class == "orderbook"
    assert result.verdict == INCOMPLETE
    assert "ask_prices" in result.target.detail


def test_a_control_tree_with_one_venue_is_picked_without_a_contract_flag(tmp_path):
    import shutil

    control = tmp_path / "control"
    control.mkdir()
    shutil.copy(SAFE, control / "SafeVault.sol")
    shutil.copy(ROOT / "harnesses/erc4626/src/MockERC20.sol", control / "MockERC20.sol")
    result = run_model(str(VULNERABLE), control_source=str(control))
    assert result.control is not None
    assert result.control.target.contract == "SafeVault"
    assert result.verdict == LEAD


STAKING_VULNERABLE = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Pool {
    uint256 public rewardRate = 1;
    uint256 public totalStaked = 1000;
    mapping(address => uint256) public balances;
    function stake(uint256 amount) external { balances[msg.sender] += amount; totalStaked += amount; }
    function withdraw(uint256 amount) external { balances[msg.sender] -= amount; totalStaked -= amount; }
    function getReward() external { }
}
"""

STAKING_GUARDED = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Pool {
    uint256 public rewardRate = 1;
    uint256 public totalStaked = 1000;
    mapping(address => uint256) public balances;
    function stake(uint256 amount) external { updateReward(msg.sender); balances[msg.sender] += amount; totalStaked += amount; }
    function withdraw(uint256 amount) external { updateReward(msg.sender); balances[msg.sender] -= amount; totalStaked -= amount; }
    function updateReward(address account) internal { }
    function getReward() external { }
}
"""


def test_a_flash_stake_is_modelled_and_the_guarded_stake_rejects(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "Pool.sol").write_text(STAKING_VULNERABLE, encoding="utf-8")
    control = tmp_path / "control"
    control.mkdir()
    (control / "Pool.sol").write_text(STAKING_GUARDED, encoding="utf-8")
    result = run_model(str(target), control_source=str(control))
    assert result.target.target.protocol_class == "staking"
    assert result.target.status == PROFITABLE
    assert result.control is not None
    assert result.control.status == UNPROFITABLE
    assert result.verdict == LEAD


def test_a_staking_pool_without_declared_rate_is_incomplete(tmp_path):
    (tmp_path / "Pool.sol").write_text(
        "pragma solidity ^0.8.20;\n"
        "contract Pool {\n"
        "    uint256 public rewardRate;\n"
        "    uint256 public totalStaked;\n"
        "    mapping(address => uint256) public balances;\n"
        "    function stake(uint256 a) external { balances[msg.sender] += a; }\n"
        "    function withdraw(uint256 a) external { balances[msg.sender] -= a; }\n"
        "}\n",
        encoding="utf-8")
    result = run_model(str(tmp_path))
    assert result.target.target.protocol_class == "staking"
    assert result.verdict == INCOMPLETE
    assert "reward_rate" in result.target.detail


BRIDGE_VULNERABLE = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Bridge {
    uint256 public totalLocked = 1000;
    mapping(bytes32 => bool) public processed;
    function lock(uint256 amount) external { totalLocked += amount; }
    function relay(bytes32 message, uint256 amount) external { }
}
"""

BRIDGE_GUARDED = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Bridge {
    uint256 public totalLocked = 1000;
    mapping(bytes32 => bool) public processed;
    function lock(uint256 amount) external { totalLocked += amount; }
    function relay(bytes32 message, uint256 amount) external { require(!processed[message]); processed[message] = true; }
}
"""


def test_a_bridge_replay_is_modelled_and_the_processed_guard_rejects(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "Bridge.sol").write_text(BRIDGE_VULNERABLE, encoding="utf-8")
    control = tmp_path / "control"
    control.mkdir()
    (control / "Bridge.sol").write_text(BRIDGE_GUARDED, encoding="utf-8")
    result = run_model(str(target), control_source=str(control))
    assert result.target.target.protocol_class == "bridge"
    assert result.target.status == PROFITABLE
    assert result.control is not None
    assert result.control.status == UNPROFITABLE
    assert result.verdict == LEAD


def test_a_bridge_without_declared_backing_is_incomplete(tmp_path):
    (tmp_path / "Bridge.sol").write_text(
        "pragma solidity ^0.8.20;\n"
        "contract Bridge {\n"
        "    uint256 public totalLocked;\n"
        "    mapping(bytes32 => bool) public processed;\n"
        "    function lock(uint256 a) external { totalLocked += a; }\n"
        "    function relay(bytes32 m, uint256 a) external { }\n"
        "}\n",
        encoding="utf-8")
    result = run_model(str(tmp_path))
    assert result.target.target.protocol_class == "bridge"
    assert result.verdict == INCOMPLETE
    assert "total_locked" in result.target.detail


def test_the_protocol_pipeline_surfaces_a_bridge_and_a_staking_pool(tmp_path):
    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    (tmp_path / "Bridge.sol").write_text(BRIDGE_VULNERABLE, encoding="utf-8")
    (tmp_path / "Pool.sol").write_text(STAKING_VULNERABLE, encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(tmp_path), protocol=True, max_depth=2, manipulation=True))
    models = {m["target"]["target"]["contract"]: m for m in result.manipulation["models"]}
    assert models["Bridge"]["target"]["target"]["protocol_class"] == "bridge"
    assert models["Bridge"]["target"]["status"] == PROFITABLE
    assert models["Pool"]["target"]["target"]["protocol_class"] == "staking"
    assert models["Pool"]["target"]["status"] == PROFITABLE


PERP_VULNERABLE = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Perp {
    uint256 public markPrice = 100;
    uint256 public indexPrice = 100;
    uint256 public fundingRate = 0;
    function openPosition(int256 size) external { }
    function closePosition() external { }
}
"""

PERP_GUARDED = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Perp {
    uint256 public markPrice = 100;
    uint256 public indexPrice = 100;
    uint256 public fundingRate = 0;
    function openPosition(int256 size) external { uint256 p = indexPrice; }
    function closePosition() external { }
}
"""


def test_a_mark_price_push_is_modelled_and_the_index_priced_venue_rejects(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "Perp.sol").write_text(PERP_VULNERABLE, encoding="utf-8")
    control = tmp_path / "control"
    control.mkdir()
    (control / "Perp.sol").write_text(PERP_GUARDED, encoding="utf-8")
    result = run_model(str(target), control_source=str(control))
    assert result.target.target.protocol_class == "perp"
    assert result.target.status == PROFITABLE
    assert result.control is not None
    assert result.control.status == UNPROFITABLE
    assert result.verdict == LEAD


def test_a_perp_without_a_declared_index_price_is_incomplete(tmp_path):
    (tmp_path / "Perp.sol").write_text(
        "pragma solidity ^0.8.20;\n"
        "contract Perp {\n"
        "    uint256 public indexPrice;\n"
        "    function openPosition(int256 s) external { }\n"
        "    function closePosition() external { }\n"
        "}\n",
        encoding="utf-8")
    result = run_model(str(tmp_path))
    assert result.target.target.protocol_class == "perp"
    assert result.verdict == INCOMPLETE
    assert "index_price" in result.target.detail


GOVERNANCE_VULNERABLE = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Governor {
    uint256 public quorum = 1000;
    uint256 public proposalValue = 10000;
    mapping(address => uint256) public balances;
    function propose() external { }
    function castVote(uint256 id) external { uint256 w = balances[msg.sender]; }
    function execute(uint256 id) external { }
}
"""

GOVERNANCE_GUARDED = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Governor {
    uint256 public quorum = 1000;
    uint256 public proposalValue = 10000;
    mapping(address => uint256) public balances;
    function propose() external { }
    function castVote(uint256 id) external { uint256 w = getPriorVotes(msg.sender); }
    function getPriorVotes(address a) public view returns (uint256) { return 0; }
    function execute(uint256 id) external { }
}
"""


def test_a_flash_loan_vote_is_modelled_and_the_snapshot_governor_rejects(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "Governor.sol").write_text(GOVERNANCE_VULNERABLE, encoding="utf-8")
    control = tmp_path / "control"
    control.mkdir()
    (control / "Governor.sol").write_text(GOVERNANCE_GUARDED, encoding="utf-8")
    result = run_model(str(target), control_source=str(control))
    assert result.target.target.protocol_class == "governance"
    assert result.target.status == PROFITABLE
    assert result.control is not None
    assert result.control.status == UNPROFITABLE
    assert result.verdict == LEAD


def test_a_governor_without_a_declared_quorum_is_incomplete(tmp_path):
    (tmp_path / "Governor.sol").write_text(
        "pragma solidity ^0.8.20;\n"
        "contract Governor {\n"
        "    uint256 public quorum;\n"
        "    function propose() external { }\n"
        "    function castVote(uint256 i) external { }\n"
        "    function execute(uint256 i) external { }\n"
        "}\n",
        encoding="utf-8")
    result = run_model(str(tmp_path))
    assert result.target.target.protocol_class == "governance"
    assert result.verdict == INCOMPLETE
    assert "quorum" in result.target.detail


GOVERNANCE_INDIRECT = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Governor {
    uint256 public quorum = 1000;
    uint256 public proposalValue = 10000;
    mapping(address => uint256) public balances;
    function propose() external { }
    function castVote(uint256 id) external { castVoteInternal(msg.sender); }
    function castVoteInternal(address a) internal { uint256 w = getPriorVotes(a); }
    function getPriorVotes(address a) public view returns (uint256) { return 0; }
    function execute(uint256 id) external { }
}
"""


def test_a_governor_that_snapshots_through_a_helper_is_guarded(tmp_path):
    (tmp_path / "Governor.sol").write_text(GOVERNANCE_INDIRECT, encoding="utf-8")
    result = run_model(str(tmp_path))
    assert result.target.target.protocol_class == "governance"
    assert result.target.status == UNPROFITABLE
    assert result.verdict == "NO_LEAD"


PERP_ORACLE = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Vault {
    address public priceFeed;
    function increasePosition(address a, address c, address i, uint256 s, bool l) external { uint256 p = getMinPrice(i); }
    function decreasePosition(address a, address c, address i, uint256 s, bool l) external { }
    function getMinPrice(address t) public view returns (uint256) { return 0; }
    function getMaxPrice(address t) public view returns (uint256) { return 0; }
}
"""


def test_an_oracle_priced_perp_is_recognised_and_guarded(tmp_path):
    (tmp_path / "Vault.sol").write_text(PERP_ORACLE, encoding="utf-8")
    result = run_model(str(tmp_path))
    assert result.target.target.protocol_class == "perp"
    assert [p.value for p in result.target.target.parameters if p.name == "guarded"] == [1]
    assert result.verdict == INCOMPLETE


GOVERNANCE_TWO_HOP = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Governor {
    uint256 public quorum = 1000;
    uint256 public proposalValue = 10000;
    mapping(address => uint256) public balances;
    function propose() external { }
    function castVote(uint256 id) external { _vote(msg.sender); }
    function _vote(address a) internal { _snapshot(a); }
    function _snapshot(address a) internal { uint256 w = getPriorVotes(a); }
    function getPriorVotes(address a) public view returns (uint256) { return 0; }
    function execute(uint256 id) external { }
}
"""


def test_a_governor_that_snapshots_two_calls_deep_is_guarded(tmp_path):
    (tmp_path / "Governor.sol").write_text(GOVERNANCE_TWO_HOP, encoding="utf-8")
    result = run_model(str(tmp_path))
    assert result.target.target.protocol_class == "governance"
    assert result.target.status == UNPROFITABLE
    assert result.verdict == "NO_LEAD"


MAPPER_BRIDGE_VULNERABLE = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Bridge {
    uint256 public totalLocked = 1000;
    uint256 public destSupply = 0;
    uint256 public dailyLimit = 500;
    function depositTokens(uint256 a) external { totalLocked += a; }
    function bridgeTokens(uint256 a) external { destSupply += a; }
    function receiveTokens(uint256 a) external { totalLocked += a; }
}
"""

MAPPER_BRIDGE_GUARDED = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Bridge {
    uint256 public totalLocked = 1000;
    uint256 public destSupply = 0;
    uint256 public dailyLimit = 500;
    function depositTokens(uint256 a) external { totalLocked += a; }
    function bridgeTokens(uint256 a) external { _checkAndUpdateDailyLimit(a); destSupply += a; }
    function _checkAndUpdateDailyLimit(uint256 a) internal { }
    function receiveTokens(uint256 a) external { totalLocked += a; }
}
"""


def test_a_mapper_bridge_is_recognised_and_the_daily_limit_guards_it(tmp_path):
    target = tmp_path / "target"; target.mkdir()
    (target / "Bridge.sol").write_text(MAPPER_BRIDGE_VULNERABLE, encoding="utf-8")
    control = tmp_path / "control"; control.mkdir()
    (control / "Bridge.sol").write_text(MAPPER_BRIDGE_GUARDED, encoding="utf-8")
    result = run_model(str(target), control_source=str(control))
    assert result.target.target.protocol_class == "bridge"
    assert result.target.status == PROFITABLE
    assert result.control is not None
    assert result.control.status == UNPROFITABLE
    assert result.verdict == LEAD


RENAMED_BRIDGE = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Bridge {
    uint256 public totalLiquidity = 1000;
    uint256 public destMinted = 0;
    mapping(bytes32 => bool) public processed;
    function send(uint256 a) external { destMinted += a; }
    function release(uint256 a) external { totalLiquidity += a; }
}
"""


def test_a_renamed_bridge_is_recognised_from_the_shape(tmp_path):
    (tmp_path / "Bridge.sol").write_text(RENAMED_BRIDGE, encoding="utf-8")
    result = run_model(str(tmp_path))
    assert result.target.target.protocol_class == "bridge"
    assert result.target.status == PROFITABLE


# --- a runtime parameter the operator declares --------------------------------
# An AMM's reserves and fee are runtime state, not source constants, so the
# extractor reports them missing and the run is INCOMPLETE. The operator may
# declare them (a read-only pool read, a published figure); the price is then
# computed from those numbers and every one is labelled `declared`, never
# presented as something the source said.

_RUNTIME_POOL = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Pool {
    uint256 public reserve0;
    uint256 public reserve1;
    function getReserves() external view returns (uint256, uint256) {
        return (reserve0, reserve1);
    }
    function swap(uint256 amount, bool xForY) external {
        if (xForY) { reserve0 += amount; reserve1 -= amount; }
        else { reserve1 += amount; reserve0 -= amount; }
    }
}
"""


def test_a_declared_reserve_turns_incomplete_into_a_priced_run(tmp_path):
    source = _write(tmp_path, "Pool.sol", _RUNTIME_POOL)
    without = run_model(str(source))
    assert without.verdict == INCOMPLETE

    result = run_model(str(source), declared={
        "reserve_x": 10**24, "reserve_y": 10**24, "fee_bps": 30})
    assert result.verdict != INCOMPLETE
    assert result.target.status in (PROFITABLE, UNPROFITABLE)
    sources = {p.name: p.source for p in result.target.target.parameters}
    assert sources["reserve_x"] == "declared:reserve_x"
    assert sources["fee_bps"] == "declared:fee_bps"
    assert result.target.target.missing == ()
    assert "declared by the operator" in result.target.target.detail


def test_an_unknown_declared_name_is_refused_not_ignored(tmp_path):
    source = _write(tmp_path, "Pool.sol", _RUNTIME_POOL)
    result = run_model(str(source), declared={"reservez": 1})
    assert result.verdict == INCOMPLETE
    joined = ", ".join(result.target.target.missing)
    assert "reservez" in joined and "unknown parameter" in joined


def test_a_declared_value_must_be_a_non_negative_integer():
    assert parse_declared(["reserve_x=1e18", "fee_bps=30"]) == {
        "reserve_x": 10**18, "fee_bps": 30}
    for bad in ("reserve_x", "reserve_x=-1", "reserve_x=abc", "=5"):
        try:
            parse_declared([bad])
        except ValueError:
            continue
        raise AssertionError(f"{bad!r} was accepted")


ACROSS_SHAPE = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Spoke {
    mapping(bytes32 => uint256) public fillStatuses;
    uint256 public numberOfDeposits;
    function depositV3(bytes32 id) external payable { numberOfDeposits++; }
    function fillV3Relay(bytes32 relayHash) external {
        require(fillStatuses[relayHash] == 0);
        fillStatuses[relayHash] = 1;
    }
}
"""


def test_a_versioned_bridge_is_recognised_by_whole_segments():
    """``depositV3`` / ``fillV3Relay`` / ``fillStatuses`` are the Across spelling.

    An exact-name match missed the whole shape and `funnel` reported "no venue
    class matched" on a real bridge; the role table is matched on whole name
    segments, so a version suffix rides along and a substring still does not
    match.
    """
    from blackheart.ingest.solidity import scan_source
    from blackheart.manipulation.model import (
        BRIDGE,
        _has_whole_segments,
        classify,
    )

    surface = tuple(c for c in scan_source(ACROSS_SHAPE, "Spoke.sol")
                    if c.kind == "contract")
    assert classify(surface)[0] == BRIDGE
    # A substring is never a match: neither a prefix nor an infix.
    assert not _has_whole_segments("deposit", "redeposit")
    assert not _has_whole_segments("allow", "pricingAllowed")
    # A multi-word synonym still matches itself, and a one-word one rides along.
    assert _has_whole_segments("dailyLimit", "dailyLimit")
    assert _has_whole_segments("deposit", "depositV3")
