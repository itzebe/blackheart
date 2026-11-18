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
import { IFrxUsd } from "src/interfaces/frax/IFrxUsd.sol";
import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import { IERC3156FlashLender } from "@openzeppelin/contracts/interfaces/IERC3156FlashLender.sol";
import { SafeERC20 } from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import { ReentrancyGuardUpgradeable } from "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";
import { BaseUpgradeableOperator } from "src/dao/operators/BaseUpgradeableOperator.sol";
import { Upgrades } from "@openzeppelin/foundry-upgrades/Upgrades.sol";
import { Options } from "@openzeppelin/foundry-upgrades/Options.sol";
import { Protocol, Mainnet } from "src/Constants.sol";

/// @dev Vault mock that models a *staked* (Convex) collateral: `maxRedeem(pair) == 0`
///      because the pair holds no idle collateral shares (they are staked in the gauge),
///      while the pair can still unstake and redeem them on demand.
contract StakedVaultMock {
    function maxRedeem(address) external pure returns (uint256) {
        return 0;
    }
}

contract StakedPairMock {
    address public immutable underlying;
    address public immutable collateral;

    constructor(address _underlying, address _collateral) {
        underlying = _underlying;
        collateral = _collateral;
    }

    function minimumRedemption() external pure returns (uint256) {
        return 100e18;
    }

    /// @dev Non-zero => collateral is staked in a Convex gauge.
    function convexPid() external pure returns (uint256) {
        return 1;
    }

    /// @dev The pair DOES hold a large, redeemable collateral position (via unstaking).
    function totalCollateral() external pure returns (uint256) {
        return type(uint256).max;
    }
}

contract StakedHandlerMock {
    using SafeERC20 for IERC20;

    IERC20 public immutable reusd;
    IERC20 public immutable underlying;

    constructor(address _reusd, address _underlying) {
        reusd = IERC20(_reusd);
        underlying = IERC20(_underlying);
    }

    function previewRedeem(address, uint256 amount) external pure returns (uint256, uint256, uint256) {
        return (amount * 110 / 100, amount, 1e16);
    }

    /// @dev The handler can always redeem staked collateral (it unstakes first).
    function redeemFromPair(address, uint256 amount, uint256, address receiver, bool) external returns (uint256) {
        reusd.safeTransferFrom(msg.sender, address(this), amount);
        underlying.safeTransfer(receiver, amount * 110 / 100);
        return amount * 110 / 100;
    }
}

contract RedemptionOperatorStakedCollateralPoC is Setup {
    using SafeERC20 for IERC20;

    uint256 internal constant FORK_BLOCK = 25_726_592;

    RedemptionOperator public redemptionOperator;
    IRedemptionOperatorKeeper public keeper;

    function setUp() public override {
        super.setUp();
        vm.createSelectFork(vm.envString("MAINNET_URL"), FORK_BLOCK);

        address[] memory initialApproved = new address[](1);
        initialApproved[0] = address(0xB0B);
        bytes memory initializerData = abi.encodeCall(RedemptionOperator.initialize, (Protocol.DEPLOYER, initialApproved));
        Options memory options;
        options.unsafeSkipAllChecks = true;
        address proxy = Upgrades.deployUUPSProxy("RedemptionOperator.sol:RedemptionOperator", initializerData, options);
        redemptionOperator = RedemptionOperator(proxy);
        keeper = IRedemptionOperatorKeeper(proxy);
        vm.prank(address(core));
        registry.setAddress("REDEMPTION_OPERATOR", proxy);
    }

    /// @notice The keeper refuses to quote a redemption for a Convex-staked pair even
    ///         though the pair holds redeemable collateral, because it gates on
    ///         `collateral.maxRedeem(pair)` which is 0 for staked collateral.
    ///         Result: every staked pair is permanently skipped -> the keeper-driven
    ///         redemption path (a core protocol liveness/peg mechanism) is dead for them.
    function test_PoC_KeeperSkipsAllStakedCollateralPairs() public {
        StakedVaultMock vault = new StakedVaultMock();
        StakedPairMock pair = new StakedPairMock(Mainnet.CRVUSD_ERC20, address(vault));
        StakedHandlerMock handler = new StakedHandlerMock(address(stablecoin), Mainnet.CRVUSD_ERC20);

        address[] memory onlyPair = new address[](1);
        onlyPair[0] = address(pair);
        vm.mockCall(address(registry), abi.encodeWithSelector(IResupplyRegistry.redemptionHandler.selector), abi.encode(address(handler)));
        vm.mockCall(address(registry), abi.encodeWithSelector(IResupplyRegistry.getAllPairAddresses.selector), abi.encode(onlyPair));

        // Funding route crvUSD -> reUSD is available and the pair's redemption is profitable.
        vm.mockCall(redemptionOperator.crvUsdFlashLender(), abi.encodeCall(IERC3156FlashLender.maxFlashLoan, (redemptionOperator.crvUsd())), abi.encode(type(uint256).max));
        vm.mockCall(redemptionOperator.crvUsdFlashLender(), abi.encodeCall(IERC3156FlashLender.flashFee, (redemptionOperator.crvUsd(), 10_000e18)), abi.encode(0));
        vm.mockCall(redemptionOperator.sCrvUsd(), abi.encodeCall(IERC4626.previewDeposit, (10_000e18)), abi.encode(10_000e18));
        vm.mockCall(redemptionOperator.reusdScrvPool(), abi.encodeCall(ICurveExchange.get_dy, (redemptionOperator.scrvIndex(), redemptionOperator.reusdIndexScrv(), 10_000e18)), abi.encode(10_000e18));
        vm.mockCall(redemptionOperator.crvUsdFrxUsdPool(), abi.encodeCall(ICurveExchange.get_dy, (redemptionOperator.crvUsdIndexFrxPool(), redemptionOperator.frxUsdIndexFrxPool(), 10_000e18)), abi.encode(0));
        deal(redemptionOperator.usdc(), redemptionOperator.morpho(), 0);

        // The pair can actually be redeemed (handler succeeds).
        assertEq(vault.maxRedeem(address(pair)), 0, "staked collateral has no idle shares");
        assertGt(pair.totalCollateral(), 0, "pair still holds redeemable collateral");

        (address bestPair, uint256 expectedProfit, , , , ) = keeper.isProfitable(10_000e18);

        // Keeper finds nothing -> the profitable, feasible redemption is never executed.
        assertEq(bestPair, address(0), "keeper must not select the staked pair (bug: it should)");
        assertEq(expectedProfit, 0, "keeper reports no profit despite a feasible redemption");
    }
}
