// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import { PairTestBase } from "./PairTestBase.t.sol";
import { MockOracle } from "test/mocks/MockOracle.sol";
import { IERC4626 } from "@openzeppelin/contracts/interfaces/IERC4626.sol";
import { console } from "lib/forge-std/src/console.sol";

/// @notice INDEPENDENT reproduction of Finding A (written from scratch, not a copy of the
///         BLACKHEART PoC). Measures the liquidation incentive actually paid to the
///         liquidator in *asset* terms for (a) a healthy liquidation, (b) a zero-fee /
///         bad-debt liquidation, and (c) a solvent borrower (negative control).
///
///         Key question: is `liquidateIncentive` scaled by the realized liquidation fee,
///         or is it a flat payout regardless of fee?
contract IndepLiqIncentiveTest is PairTestBase {

    MockOracle mockOracle;
    uint256 constant BPS = 10_000;

    function setUp() public override {
        super.setUp();
        mockOracle = new MockOracle("Mock Oracle", 1e18);
        vm.prank(address(core));
        pair.setOracle(address(mockOracle));

        collateral.approve(address(pair), type(uint256).max);
        underlying.approve(address(pair), type(uint256).max);
        stablecoin.approve(address(liquidationHandler), type(uint256).max);
        stablecoin.approve(address(insurancePool), type(uint256).max);
        deal(address(stablecoin), address(this), 1_000_000e18);
        insurancePool.deposit(1_000_000e18, address(this));

        vm.prank(pair.owner());
        pair.setBorrowLimit(5_000_000e18);
    }

    function _illiquidateCollateral() internal {
        deal(address(collateral), user1, collateral.totalSupply() * 10_000);
        IERC4626 c = IERC4626(address(collateral));
        uint256 toRedeem = c.maxRedeem(user1);
        vm.startPrank(user1);
        c.redeem(toRedeem, user1, user1);
        vm.stopPrank();
    }

    /// Set the collateral/debt ratio to `_collateralValueBps` (collateral value / debt).
    function _setCollateralValueRatio(uint256 _borrowAmount, uint256 _collateralValueBps) internal {
        borrow(pair, _borrowAmount, calculateMinUnderlyingNeededForBorrow(_borrowAmount));
        uint256 debt = pair.toBorrowAmount(pair.userBorrowShares(address(this)), true, true);
        uint256 userCollateral = pair.userCollateralBalance(address(this));
        uint256 targetExchangeRate = userCollateral * BPS * EXCHANGE_PRECISION / (debt * _collateralValueBps);
        mockOracle.setPrice(1e36 / targetExchangeRate);
        skip(1);
        pair.updateExchangeRate();
    }

    function _incentivePaid() internal returns (uint256 assetEquivalent) {
        uint256 before = collateral.balanceOf(address(this));
        liquidationHandler.liquidate(address(pair), address(this));
        uint256 shares = collateral.balanceOf(address(this)) - before;
        assetEquivalent = IERC4626(address(collateral)).convertToAssets(shares);
    }

    /// Negative control: a solvent borrower cannot be liquidated, so no incentive is paid.
    function test_NegControl_SolventBorrowerNoIncentive() public {
        borrow(pair, 1_000e18, calculateMinUnderlyingNeededForBorrow(1_000e18));
        vm.expectRevert();
        liquidationHandler.liquidate(address(pair), address(this));
    }

    /// Healthy liquidation: collateral worth 105% of debt => realized fee ~5% of debt.
    function test_HealthyLiquidation_IncentiveEqualsCap() public {
        _setCollateralValueRatio(5_000e18, 10_500);
        _illiquidateCollateral();
        uint256 paid = _incentivePaid();
        console.log("healthy: incentive paid (assets)", paid);
        // For a large fee the team's intended formula (fee*50%, capped 25e18) also == 25e18.
        assertApproxEqAbs(paid, 25e18, 10, "healthy liquidation pays the 25e18 cap");
    }

    /// Zero-fee / bad-debt liquidation: collateral worth 90% of debt => realized fee == 0.
    function test_BadDebtLiquidation_StillPaysFlatIncentive() public {
        _setCollateralValueRatio(5_000e18, 9_000);
        _illiquidateCollateral();

        uint256 userCollateral = pair.userCollateralBalance(address(this));
        (,, uint256 exchangeRate) = pair.exchangeRateInfo();
        uint256 debt = pair.toBorrowAmount(pair.userBorrowShares(address(this)), true, true);
        uint256 principalCollateral = debt * exchangeRate / EXCHANGE_PRECISION;

        uint256 paid = _incentivePaid();
        console.log("bad-debt: user collateral shares ", userCollateral);
        console.log("bad-debt: principal collateral   ", principalCollateral);
        console.log("bad-debt: incentive paid (assets)", paid);

        // no fee exists: seized <= principal
        assertGe(principalCollateral, userCollateral, "must be a no-fee (bad-debt) liquidation");
        // but the flat incentive is still paid in full => loss to the Insurance Pool recovery
        assertApproxEqAbs(paid, 25e18, 10, "bad-debt liquidation still pays the flat 25e18 incentive");
    }

    /// Boundary: a small fee (fee < 50e18) is where the flat payout overpays most.
    /// collateral worth 100.9% of debt => fee ~0.9% of 5000 = 45e18; intended = 22.5e18.
    function test_SmallFeeOverpays() public {
        _setCollateralValueRatio(5_000e18, 10_090);
        _illiquidateCollateral();
        uint256 paid = _incentivePaid();
        console.log("small-fee: incentive paid (assets)", paid);
        // intended = min(fee*50%, 25e18); with fee ~45e18 that is ~22.5e18 < 25e18
        assertApproxEqAbs(paid, 25e18, 10, "flat payout exceeds fee-proportional payout");
    }
}
