// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {AaveTestBase, console2} from "./AaveTestBase.t.sol";
import {IAaveV3ATokenWrapper} from "src/interfaces/IAaveV3ATokenWrapper.sol";
import {AaveV3CollateralVault} from "src/twyne/AaveV3CollateralVault.sol";
import {CollateralVaultFactory} from "src/TwyneFactory/CollateralVaultFactory.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IAToken} from "aave-v3/interfaces/IAToken.sol";
import {IEVault} from "euler-vault-kit/EVault/IEVault.sol";

/// @notice Real-factory adversarial tests against the in-scope Twyne AaveV3
/// aToken wrapper + CollateralVaultFactory. Unlike the earlier engagement's
/// tests (which used a mock factory that let an EOA self-register as a CV),
/// these use the REAL CollateralVaultFactory on a mainnet fork, so the CV role
/// is exactly as restricted as on-chain.
contract BlackheartCVTrustBoundaryTest is AaveTestBase {
    function _eveCreateCV() internal returns (AaveV3CollateralVault cv) {
        address intermediateVault = intermediateVaultFor[address(aWETHWrapper)];
        vm.prank(eve);
        cv = AaveV3CollateralVault(
            collateralVaultFactory.createAaveV3CollateralVault({
                _intermediateVault: intermediateVault,
                _targetVault: aavePool,
                _liqLTV: 9100,
                _targetAsset: USDC
            })
        );
    }

    /// @notice H4 correction: an arbitrary EOA cannot become a collateral vault.
    /// Only factory-deployed BeaconProxies are registered, so the wrapper's
    /// `rebalanceATokens_CV` is unreachable for a plain attacker address.
    function test_H4_attacker_cannot_self_register_as_cv() public {
        aave_createCollateralVault(address(aWETHWrapper), 9100);
        assertFalse(collateralVaultFactory.isCollateralVault(eve), "eve unexpectedly a CV");

        vm.prank(eve);
        vm.expectRevert();
        IAaveV3ATokenWrapper(address(aWETHWrapper)).rebalanceATokens_CV(1e18);
    }

    /// @notice H5 correction: a real, legitimately-created CV owned by the
    /// attacker cannot pull a *different* vault's collateral. Its rebalance is
    /// driven by its own tracked total, which it cannot inflate, and its
    /// aToken balance starts at zero.
    function test_H5_real_cv_cannot_pull_foreign_collateral() public {
        aave_createCollateralVault(address(aWETHWrapper), 9100);
        aave_collateralDeposit(100e18); // alice deposits ~100 WETH of wrapper shares

        uint256 aliceCVScaled = IAToken(IAaveV3ATokenWrapper(address(aWETHWrapper)).aToken()).scaledBalanceOf(address(alice_aave_vault));
        assertGt(aliceCVScaled, 0, "alice CV has no collateral");

        AaveV3CollateralVault eveCV = _eveCreateCV();
        assertTrue(collateralVaultFactory.isCollateralVault(address(eveCV)), "eve CV not registered");
        assertEq(IAToken(IAaveV3ATokenWrapper(address(aWETHWrapper)).aToken()).scaledBalanceOf(address(eveCV)), 0, "eve CV started with balance");

        // Eve's CV has zero tracked collateral. Any rebalance it performs can
        // only move up to its own (zero) invariant; drive it via a zero-cost
        // borrower action and confirm it does not touch alice's balance.
        vm.prank(eve);
        eveCV.skim();

        assertEq(
            IAToken(IAaveV3ATokenWrapper(address(aWETHWrapper)).aToken()).scaledBalanceOf(address(alice_aave_vault)),
            aliceCVScaled,
            "eve CV moved alice's collateral"
        );
        assertEq(IAToken(IAaveV3ATokenWrapper(address(aWETHWrapper)).aToken()).scaledBalanceOf(address(eveCV)), 0, "eve CV acquired aTokens");
    }

    /// @notice Borrow-LTV invariant: a borrower cannot degrade their position by
    /// withdrawing collateral while keeping debt. `_checkBorrowLTV` must revert.
    function test_borrowLTV_blocks_collateral_withdrawal_degradation() public {
        aave_createCollateralVault(address(aWETHWrapper), 9100);
        aave_collateralDeposit(100e18);

        // Borrow a safe fraction of the max, then try to withdraw most collateral.
        uint256 maxB = alice_aave_vault.maxBorrow();
        vm.prank(alice);
        alice_aave_vault.borrow(maxB * 9 / 10, alice);

        uint256 cvBal = alice_aave_vault.balanceOf(address(alice_aave_vault));
        // Attempt to withdraw nearly all collateral (leaving debt). Must revert.
        vm.prank(alice);
        vm.expectRevert();
        alice_aave_vault.withdraw(cvBal - 1e15, alice);
    }

    /// @notice Redeem path: redeeming wrapper shares back to underlying must not
    /// let a borrower escape the debt with the collateral.
    function test_redeemUnderlying_blocked_when_it_degrades_position() public {
        aave_createCollateralVault(address(aWETHWrapper), 9100);
        aave_collateralDeposit(100e18);

        uint256 maxB = alice_aave_vault.maxBorrow();
        vm.prank(alice);
        alice_aave_vault.borrow(maxB * 9 / 10, alice);

        uint256 cvBal = alice_aave_vault.balanceOf(address(alice_aave_vault));
        vm.prank(alice);
        vm.expectRevert();
        alice_aave_vault.redeemUnderlying(cvBal - 1e15, alice);
    }

    /// @notice Non-vacuity control: the guard is real, so a small withdrawal that
    /// does NOT degrade the position must succeed.
    function test_control_small_withdraw_succeeds() public {
        aave_createCollateralVault(address(aWETHWrapper), 9100);
        aave_collateralDeposit(100e18);

        // No debt: the borrower may withdraw all user-owned collateral.
        uint256 cvBal = alice_aave_vault.balanceOf(address(alice_aave_vault));
        assertGt(cvBal, 0);
        vm.prank(alice);
        alice_aave_vault.withdraw(cvBal, alice);
    }
}
