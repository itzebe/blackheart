// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import { console } from "lib/forge-std/src/console.sol";
import { IResupplyPair } from "src/interfaces/IResupplyPair.sol";
import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import { IERC4626 } from "@openzeppelin/contracts/interfaces/IERC4626.sol";
import { IInsurancePool } from "src/interfaces/IInsurancePool.sol";
import { PairTestBase } from "./PairTestBase.t.sol";

// Exploratory harness for the Resupply deep dive.
contract DeepDivePoC is PairTestBase {
    function setUp() public override {
        super.setUp();
        vm.startPrank(pair.owner());
        pair.setBorrowLimit(500_000e18);
        redemptionHandler.updateGuardSettings(false, 1e18);
        vm.stopPrank();
    }

    // ---- Probe 1: redemption conservation + write-off accounting ----
    function test_probe_redeem_accounting() public {
        uint256 collateralAmount = 1_500_000e18;
        uint256 borrowAmount = 500_000e18;
        uint256 redeemAmount = 10_000e18;

        addCollateral(pair, convertToShares(address(collateral), collateralAmount));
        borrow(pair, borrowAmount, 0);

        (uint256 tba0, uint256 tbs0) = pair.totalBorrow();
        uint256 userCollBefore = pair.userCollateralBalance(address(this));
        uint256 totalCollBefore = pair.totalCollateral();

        deal(address(stablecoin), address(this), redeemAmount);
        stablecoin.approve(address(redemptionHandler), type(uint256).max);

        uint256 collBefore = collateral.balanceOf(address(this));
        redemptionHandler.redeemFromPair(address(pair), redeemAmount, type(uint256).max, address(this), false);
        uint256 collReceived = collateral.balanceOf(address(this)) - collBefore;

        (uint256 tba1, uint256 tbs1) = pair.totalBorrow();
        console.log("borrow amount delta", tba0 - tba1);
        console.log("borrow shares delta", tbs0 - tbs1);
        console.log("collateral shares received", collReceived);

        uint256 userCollAfter = pair.userCollateralBalance(address(this));
        console.log("user collateral before", userCollBefore);
        console.log("user collateral after", userCollAfter);
        console.log("user collateral delta", userCollBefore - userCollAfter);

        uint256 totalCollAfter = pair.totalCollateral();
        console.log("total collateral before", totalCollBefore);
        console.log("total collateral after", totalCollAfter);
        console.log("total collateral delta", totalCollBefore - totalCollAfter);

        (uint256 shares, uint256 coll) = pair.getUserSnapshot(address(this));
        console.log("snapshot shares", shares);
        console.log("snapshot coll", coll);
    }

    // ---- Probe 2: redeem straight to collateral, check for stuck funds ----
    function test_probe_redeem_no_unwrap() public {
        uint256 collateralAmount = 1_500_000e18;
        uint256 borrowAmount = 500_000e18;
        uint256 redeemAmount = 10_000e18;

        addCollateral(pair, convertToShares(address(collateral), collateralAmount));
        borrow(pair, borrowAmount, 0);

        deal(address(stablecoin), address(this), redeemAmount);
        stablecoin.approve(address(redemptionHandler), type(uint256).max);

        uint256 handlerCollBefore = collateral.balanceOf(address(redemptionHandler));
        uint256 recvCollBefore = collateral.balanceOf(address(this));
        redemptionHandler.redeemFromPair(address(pair), redeemAmount, type(uint256).max, address(this), false);
        console.log("handler collateral delta", collateral.balanceOf(address(redemptionHandler)) - handlerCollBefore);
        console.log("receiver collateral delta", collateral.balanceOf(address(this)) - recvCollBefore);
    }

    // ---- Probe 4: insurance pool share accounting under burn ----
    function test_probe_ip_burn() public {
        deal(address(stablecoin), address(this), 1000e18);
        stablecoin.approve(address(insurancePool), type(uint256).max);
        insurancePool.deposit(1000e18, address(this));
        uint256 shares = insurancePool.balanceOf(address(this));
        console.log("shares", shares);
        console.log("assets", insurancePool.convertToAssets(shares));
        console.log("maxBurnable", insurancePool.maxBurnableAssets());
    }
}
