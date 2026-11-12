// SPDX-License-Identifier: MIT

pragma solidity ^0.8.28;

import {BlackheartTwoBorrowerBase} from "./BlackheartTwoBorrowerBase.t.sol";
import {EulerCollateralVault} from "src/twyne/EulerCollateralVault.sol";
import {IEVault} from "euler-vault-kit/EVault/IEVault.sol";
import {IEVC} from "ethereum-vault-connector/interfaces/IEthereumVaultConnector.sol";
import {EulerRouter} from "euler-price-oracle/src/EulerRouter.sol";
import {IERC20} from "openzeppelin-contracts/token/ERC20/IERC20.sol";
import {console2} from "forge-std/console2.sol";

/// @notice Shared-cash manipulation hunt (mission 03, H7/H8).
/// @dev `_invariantCollateralAmount()` reads the SHARED `intermediateVault.cash()`.
///   A whale (or any CLP) can move that cash arbitrarily in one block. These tests
///   assert that such movement cannot change another borrower's collateral, debt,
///   or liquidation status, and cannot create value for the manipulator.
contract BlackheartCashManipTest is BlackheartTwoBorrowerBase {
    address whale;

    function setUp() public override {
        super.setUp();
        whale = makeAddr("whale");
        // Whale holds a large amount of the collateral eToken.
        dealEToken(eulerWETH, whale, 5_000 ether);
    }

    function _warpAndAccrue(uint256 secs) internal {
        vm.warp(block.timestamp + secs);
        // Touch the intermediate vault so interest is realised before measuring.
        // A 1-unit deposit+withdraw round-trip forces accrueInterest.
        vm.startPrank(whale);
        IERC20(eulerWETH).approve(address(_intermediate()), type(uint256).max);
        uint256 shares = _intermediate().deposit(1e15, whale);
        _intermediate().withdraw(shares, whale, whale);
        vm.stopPrank();
    }

    /// @notice Whale floods the shared pool with cash, then drains it, while a victim
    ///   borrower has an open position. The victim's C/debt/status must not move.
    function test_H7_cashFloodAndDrain_cannotMoveVictim() public {
        _seedCredit(CREDIT_LP_AMOUNT);
        EulerCollateralVault victim = _openPosition(alice, 2 ether, 600 * 1e6, 9000);

        uint256 cBefore = _userCollateral(victim);
        uint256 debtBefore = _reserved(victim);

        // Flood: whale deposits all its eWETH into the shared pool (cash up).
        uint256 whaleBal = IERC20(eulerWETH).balanceOf(whale);
        vm.startPrank(whale);
        IERC20(eulerWETH).approve(address(_intermediate()), type(uint256).max);
        _intermediate().deposit(whaleBal, whale);
        vm.stopPrank();

        assertEq(_userCollateral(victim), cBefore, "flood moved victim C");
        assertEq(_reserved(victim), debtBefore, "flood moved victim debt");
        assertFalse(victim.canLiquidate(), "flood made victim liquidatable");

        // Drain: whale withdraws everything it just deposited (cash down).
        uint256 shares = _intermediate().balanceOf(whale);
        vm.startPrank(whale);
        _intermediate().withdraw(shares, whale, whale);
        vm.stopPrank();

        assertEq(_userCollateral(victim), cBefore, "drain moved victim C");
        assertEq(_reserved(victim), debtBefore, "drain moved victim debt");
        assertFalse(victim.canLiquidate(), "drain made victim liquidatable");
    }

    /// @notice Whale floods the pool then the victim calls rebalance(). The victim's
    ///   own collateral C must be unchanged (rebalance only adjusts the reserve).
    function test_H7_cashFlood_rebalance_preservesC() public {
        _seedCredit(CREDIT_LP_AMOUNT);
        EulerCollateralVault victim = _openPosition(alice, 3 ether, 600 * 1e6, 9000);

        uint256 cBefore = _userCollateral(victim);

        uint256 whaleBal = IERC20(eulerWETH).balanceOf(whale);
        vm.startPrank(whale);
        IERC20(eulerWETH).approve(address(_intermediate()), type(uint256).max);
        _intermediate().deposit(whaleBal, whale);
        vm.stopPrank();

        // Anyone (eve) may rebalance; whether it succeeds or reverts, C must be preserved.
        vm.prank(eve);
        try victim.rebalance() {} catch {}

        assertEq(_userCollateral(victim), cBefore, "rebalance under flood changed victim C");
        assertFalse(victim.canLiquidate(), "rebalance under flood made victim liquidatable");
    }

    /// @notice Drain the pool to near-zero cash, then rebalance a victim: the reserve
    ///   must be restored from the vault's own collateral, never minted for free.
    function test_H7_cashDrain_rebalance_preservesC() public {
        _seedCredit(CREDIT_LP_AMOUNT);
        EulerCollateralVault victim = _openPosition(alice, 3 ether, 600 * 1e6, 9000);

        uint256 cBefore = _userCollateral(victim);
        uint256 victimWethBefore = IERC20(eulerWETH).balanceOf(address(victim));

        // Drain: bob (the only CLP) withdraws as much cash as the pool allows.
        uint256 bobWithdraw = _intermediate().maxWithdraw(bob);
        vm.startPrank(bob);
        _intermediate().withdraw(bobWithdraw, bob, bob);
        vm.stopPrank();

        vm.prank(eve);
        try victim.rebalance() {} catch {}

        // C must be preserved; the vault never gains eWETH out of thin air.
        assertEq(_userCollateral(victim), cBefore, "drain+rebalance changed victim C");
        assertLe(
            IERC20(eulerWETH).balanceOf(address(victim)),
            victimWethBefore,
            "victim gained eWETH from rebalance"
        );
    }

    /// @notice Heavy interest accrual on the shared pool must not move a *different*
    ///   borrower's collateral or debt beyond its own position's accrual.
    function test_H8_interestAccrual_noCrossContamination() public {
        _seedCredit(CREDIT_LP_AMOUNT);
        EulerCollateralVault va = _openPosition(alice, 2 ether, 600 * 1e6, 9000);
        EulerCollateralVault vc = _openPosition(carol, 2 ether, 600 * 1e6, 9000);

        // Measure carol's C right before and right after alice's action, at the same
        // timestamp, so interest cannot confound the comparison.
        _warpAndAccrue(1 hours);
        uint256 cCarolBefore = _userCollateral(vc);

        // alice deposits more collateral (touches the shared pool on her own vault).
        _deposit(va, alice, 0.5 ether);

        uint256 cCarolAfter = _userCollateral(vc);
        assertEq(cCarolAfter, cCarolBefore, "alice action moved carol C");
        assertFalse(vc.canLiquidate(), "carol became liquidatable after alice action");
    }
}
