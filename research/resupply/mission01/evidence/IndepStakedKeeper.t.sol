// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import { Setup } from "test/integration/Setup.sol";
import { RedemptionOperator } from "src/dao/operators/RedemptionOperator.sol";
import { IResupplyPair } from "src/interfaces/IResupplyPair.sol";
import { IResupplyRegistry } from "src/interfaces/IResupplyRegistry.sol";
import { IRedemptionHandler } from "src/interfaces/IRedemptionHandler.sol";
import { IRedemptionOperatorKeeper } from "src/interfaces/IRedemptionOperatorKeeper.sol";
import { IERC4626 } from "src/interfaces/IERC4626.sol";
import { ICurveExchange } from "src/interfaces/curve/ICurveExchange.sol";
import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import { IERC3156FlashLender } from "@openzeppelin/contracts/interfaces/IERC3156FlashLender.sol";
import { SafeERC20 } from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import { BaseUpgradeableOperator } from "src/dao/operators/BaseUpgradeableOperator.sol";
import { ReentrancyGuardUpgradeable } from "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";
import { Upgrades } from "@openzeppelin/foundry-upgrades/Upgrades.sol";
import { Options } from "@openzeppelin/foundry-upgrades/Options.sol";
import { Protocol, Mainnet } from "src/Constants.sol";

/// @dev Vault mock whose `maxRedeem` mirrors a Convex-staked position: the pair holds no
///      idle shares (they are staked in the gauge), so maxRedeem(pair) == 0, while the
///      pair's totalCollateral (gauge balance) is large and redeemable after unstaking.
contract StakedVault {
    function maxRedeem(address) external pure returns (uint256) { return 0; }
}

/// @dev Unstaked counterpart: idle shares present, maxRedeem > 0.
contract LiquidVault {
    function maxRedeem(address) external pure returns (uint256) { return type(uint256).max; }
}

contract PairMock {
    address public immutable underlying;
    address public immutable collateral;
    uint256 private immutable _pid;
    constructor(address u, address c, uint256 pid) { underlying = u; collateral = c; _pid = pid; }
    function minimumRedemption() external pure returns (uint256) { return 100e18; }
    function convexPid() external view returns (uint256) { return _pid; }
    function totalCollateral() external pure returns (uint256) { return type(uint256).max; }
}

contract HandlerMock {
    using SafeERC20 for IERC20;
    IERC20 public immutable reusd;
    IERC20 public immutable underlying;
    constructor(address r, address u) { reusd = IERC20(r); underlying = IERC20(u); }
    function previewRedeem(address, uint256 a) external pure returns (uint256, uint256, uint256) { return (a * 110 / 100, a, 1e16); }
    function redeemFromPair(address, uint256 a, uint256, address recv, bool) external returns (uint256) {
        reusd.safeTransferFrom(msg.sender, address(this), a);
        underlying.safeTransfer(recv, a * 110 / 100);
        return a * 110 / 100;
    }
}

contract IndepStakedKeeperTest is Setup {
    using SafeERC20 for IERC20;
    uint256 internal constant FORK_BLOCK = 25_726_592;

    RedemptionOperator internal op;
    IRedemptionOperatorKeeper internal keeper;

    function setUp() public override {
        super.setUp();
        vm.createSelectFork(vm.envString("MAINNET_URL"), FORK_BLOCK);
        address[] memory approved = new address[](1);
        approved[0] = address(0xB0B);
        Options memory o; o.unsafeSkipAllChecks = true;
        address proxy = Upgrades.deployUUPSProxy("RedemptionOperator.sol:RedemptionOperator", abi.encodeCall(RedemptionOperator.initialize, (Protocol.DEPLOYER, approved)), o);
        op = RedemptionOperator(proxy);
        keeper = IRedemptionOperatorKeeper(proxy);
        vm.prank(address(core));
        registry.setAddress("REDEMPTION_OPERATOR", proxy);
    }

    function _mockFunding(uint256 amount) internal {
        vm.mockCall(op.crvUsdFlashLender(), abi.encodeCall(IERC3156FlashLender.maxFlashLoan, (op.crvUsd())), abi.encode(type(uint256).max));
        vm.mockCall(op.crvUsdFlashLender(), abi.encodeCall(IERC3156FlashLender.flashFee, (op.crvUsd(), amount)), abi.encode(0));
        vm.mockCall(op.sCrvUsd(), abi.encodeCall(IERC4626.previewDeposit, (amount)), abi.encode(amount));
        vm.mockCall(op.reusdScrvPool(), abi.encodeCall(ICurveExchange.get_dy, (op.scrvIndex(), op.reusdIndexScrv(), amount)), abi.encode(amount));
        vm.mockCall(op.crvUsdFrxUsdPool(), abi.encodeCall(ICurveExchange.get_dy, (op.crvUsdIndexFrxPool(), op.frxUsdIndexFrxPool(), amount)), abi.encode(0));
        deal(op.usdc(), op.morpho(), 0);
    }

    function _run(address vault, uint256 pid) internal returns (address bestPair, uint256 profit) {
        PairMock pair = new PairMock(Mainnet.CRVUSD_ERC20, vault, pid);
        HandlerMock handler = new HandlerMock(address(stablecoin), Mainnet.CRVUSD_ERC20);
        address[] memory only = new address[](1);
        only[0] = address(pair);
        vm.mockCall(address(registry), abi.encodeWithSelector(IResupplyRegistry.redemptionHandler.selector), abi.encode(address(handler)));
        vm.mockCall(address(registry), abi.encodeWithSelector(IResupplyRegistry.getAllPairAddresses.selector), abi.encode(only));
        _mockFunding(10_000e18);
        (bestPair, profit, , , , ) = keeper.isProfitable(10_000e18);
    }

    /// Positive control: an *unstaked* pair (maxRedeem > 0) IS selected by the keeper.
    function test_Control_UnstakedPairSelected() public {
        (address bestPair, uint256 profit) = _run(address(new LiquidVault()), 0);
        assertTrue(bestPair != address(0), "unstaked pair should be selected");
        assertGt(profit, 0, "unstaked pair should be profitable");
    }

    /// The bug: a Convex-staked pair (maxRedeem == 0) is silently skipped even though
    /// its collateral is large and redeemable after unstaking.
    function test_StakedPairSkipped() public {
        (address bestPair, uint256 profit) = _run(address(new StakedVault()), 1);
        assertEq(bestPair, address(0), "staked pair is skipped (bug)");
        assertEq(profit, 0, "no profit quoted for staked pair");
    }
}
