// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import { PairTestBase } from "./PairTestBase.t.sol";
import { LiquidationHandler } from "src/protocol/LiquidationHandler.sol";
import { MockOracle } from "test/mocks/MockOracle.sol";
import { IERC4626 } from "@openzeppelin/contracts/interfaces/IERC4626.sol";
import { console } from "lib/forge-std/src/console.sol";

/// @notice PoC: LiquidationHandler pays a flat `liquidateIncentive` (25e18 in
///         collateral-asset terms) to the liquidator on EVERY liquidation, including
///         bad-debt liquidations that realize no liquidation fee at all.
///
///         In a bad-debt liquidation the seized collateral is worth less than the debt
///         that the Insurance Pool must burn, so there is no fee to fund the reward.
///         The flat incentive is therefore taken directly out of the collateral that
///         would otherwise be the Insurance Pool's recovery -> a guaranteed loss of
///         25e18 collateral (in asset terms) per bad-debt liquidation.
///
///         The team's own unmerged branch `origin/codex/fix-liquidation-incentive`
///         ("scale liquidation incentive by realized fee") confirms the intended
///         behavior: pay a share of the *realized fee* (zero for bad debt), capped.
contract LiquidationIncentiveOverpayPoC is PairTestBase {

    MockOracle mockOracle;

    function setUp() public override {
        super.setUp();

        mockOracle = new MockOracle("Mock Oracle", 1e18);
        vm.prank(address(core));
        pair.setOracle(address(mockOracle));

        collateral.approve(address(pair), type(uint256).max);
        underlying.approve(address(pair), type(uint256).max);
        stablecoin.approve(address(liquidationHandler), type(uint256).max);
        stablecoin.approve(address(insurancePool), type(uint256).max);

        depositToInsurancePool(1_000_000e18);

        vm.prank(pair.owner());
        pair.setBorrowLimit(5_000_000e18);
    }

    function depositToInsurancePool(uint256 _amount) public {
        deal(address(stablecoin), address(this), _amount);
        insurancePool.deposit(_amount, address(this));
    }

    function withdrawLiquidityFromMarket() public {
        deal(address(collateral), user1, collateral.totalSupply() * 10000);
        IERC4626 _collateral = IERC4626(address(collateral));
        uint256 toRedeem = _collateral.maxRedeem(user1);
        vm.startPrank(user1);
        _collateral.redeem(toRedeem, user1, user1);
        vm.stopPrank();
    }

    /// Build a position whose collateral is worth `_collateralValueBps` of its debt
    /// (9000 => collateral worth 90% of debt => bad debt).
    function _buildUnderwaterPosition(uint256 _borrowAmount, uint256 _collateralValueBps) internal {
        borrow(pair, _borrowAmount, calculateMinUnderlyingNeededForBorrow(_borrowAmount));

        uint256 debtAmount = pair.toBorrowAmount(pair.userBorrowShares(address(this)), true, true);
        uint256 userCollateral = pair.userCollateralBalance(address(this));
        // want: userCollateral / exchangeRate  ==  debtAmount * collateralValueBps / 1e4
        uint256 targetExchangeRate = userCollateral * 10_000 * EXCHANGE_PRECISION / (debtAmount * _collateralValueBps);
        mockOracle.setPrice(1e36 / targetExchangeRate);
        skip(1);
        pair.updateExchangeRate();

        assertGt(getCurrentLTV(pair, address(this)), pair.maxLTV(), "position must be liquidatable");
    }

    function test_PoC_BadDebtLiquidationStillPaysFullFlatIncentive() public {
        _buildUnderwaterPosition(5_000e18, 9_000); // collateral worth ~90% of debt => bad debt

        withdrawLiquidityFromMarket(); // make collateral illiquid so it cannot be redeemed to underlying

        uint256 userCollateral = pair.userCollateralBalance(address(this));
        (,, uint256 exchangeRate) = pair.exchangeRateInfo();
        uint256 debtAmount = pair.toBorrowAmount(pair.userBorrowShares(address(this)), true, true);
        uint256 principalCollateral = debtAmount * exchangeRate / EXCHANGE_PRECISION;

        uint256 incentive = liquidationHandler.liquidateIncentive();
        uint256 expectedIncentiveShares = IERC4626(address(collateral)).convertToShares(incentive);

        uint256 before = collateral.balanceOf(address(this));
        liquidationHandler.liquidate(address(pair), address(this));
        uint256 received = collateral.balanceOf(address(this)) - before;

        console.log("user collateral shares            :", userCollateral);
        console.log("principal collateral (debt valued):", principalCollateral);
        console.log("flat liquidateIncentive (assets)  :", incentive);
        console.log("expected incentive shares         :", expectedIncentiveShares);
        console.log("actual incentive shares to liq    :", received);

        // Sanity: this is a bad-debt liquidation (seized collateral <= principal, no fee).
        assertGe(principalCollateral, userCollateral, "must be a no-fee / bad-debt liquidation");

        // The liquidator is still paid the full flat incentive, in assets terms.
        assertGt(received, 0, "liquidator paid despite zero realized fee");
        assertEq(received, expectedIncentiveShares, "flat incentive paid out of IP recovery");
    }
}
