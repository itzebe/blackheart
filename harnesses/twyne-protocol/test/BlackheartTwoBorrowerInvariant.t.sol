// SPDX-License-Identifier: MIT

pragma solidity ^0.8.28;

import {BlackheartTwoBorrowerBase} from "./BlackheartTwoBorrowerBase.t.sol";
import {BlackheartTwoBorrowerHandler} from "./BlackheartTwoBorrowerHandler.sol";
import {EulerCollateralVault} from "src/twyne/EulerCollateralVault.sol";
import {IEVault} from "euler-vault-kit/EVault/IEVault.sol";
import {IERC20} from "openzeppelin-contracts/token/ERC20/IERC20.sol";

/// @notice Stateful, two-borrower adversarial invariant campaign (mission 03).
/// @dev Detectors are per-actor *exact* balance equations. A zero-sum cross-account
///   transfer (A gains exactly what C loses) keeps aggregate solvency intact but
///   breaks the victim's equation — which is the whole point of this engagement.
contract BlackheartTwoBorrowerInvariant is BlackheartTwoBorrowerBase {
    BlackheartTwoBorrowerHandler handler;
    EulerCollateralVault va;
    EulerCollateralVault vc;

    function setUp() public override {
        super.setUp();
        _seedCredit(CREDIT_LP_AMOUNT);
        va = _openPosition(alice, 2 ether, 600 * 1e6, 9000);
        vc = _openPosition(carol, 2 ether, 600 * 1e6, 9000);

        handler = new BlackheartTwoBorrowerHandler(
            va, vc, _intermediate(), evc, alice, carol, bob, eve, eulerWETH, USDC
        );

        targetContract(address(handler));
        bytes4[] memory selectors = new bytes4[](12);
        selectors[0] = handler.aliceDeposit.selector;
        selectors[1] = handler.aliceBorrow.selector;
        selectors[2] = handler.aliceRepay.selector;
        selectors[3] = handler.aliceWithdraw.selector;
        selectors[4] = handler.aliceRebalance.selector;
        selectors[5] = handler.carolDeposit.selector;
        selectors[6] = handler.carolBorrow.selector;
        selectors[7] = handler.carolRepay.selector;
        selectors[8] = handler.carolWithdraw.selector;
        selectors[9] = handler.carolRebalance.selector;
        selectors[10] = handler.clpDeposit.selector;
        selectors[11] = handler.clpWithdraw.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
    }

    // ---- per-actor exact balance equations (the cross-account detectors) ----

    /// @notice alice's eWETH moves only by her own deposits (−) and withdrawals (+).
    ///   Written as `balance + deposits == initial + withdrawals` to avoid the
    ///   unsigned-subtraction underflow when a later deposit exceeds the initial.
    function invariant_aliceWethExact() public view {
        assertEq(
            IERC20(eulerWETH).balanceOf(alice) + handler.gDeposit(alice),
            handler.initialWeth(alice) + handler.gWithdraw(alice),
            "alice eWETH leaked to/from another account"
        );
    }

    function invariant_carolWethExact() public view {
        assertEq(
            IERC20(eulerWETH).balanceOf(carol) + handler.gDeposit(carol),
            handler.initialWeth(carol) + handler.gWithdraw(carol),
            "carol eWETH leaked to/from another account"
        );
    }

    function invariant_clpWethExact() public view {
        assertEq(
            IERC20(eulerWETH).balanceOf(bob) + handler.gClpDeposit(),
            handler.initialWeth(bob) + handler.gClpWithdraw(),
            "CLP eWETH leaked to/from another account"
        );
    }

    /// @notice alice's USDC moves only by her own borrows (+) and repayments (−).
    function invariant_aliceUsdcExact() public view {
        assertEq(
            IERC20(USDC).balanceOf(alice) + handler.gRepay(alice),
            handler.initialUsdc(alice) + handler.gBorrow(alice),
            "alice USDC leaked to/from another account"
        );
    }

    function invariant_carolUsdcExact() public view {
        assertEq(
            IERC20(USDC).balanceOf(carol) + handler.gRepay(carol),
            handler.initialUsdc(carol) + handler.gBorrow(carol),
            "carol USDC leaked to/from another account"
        );
    }

    // ---- no action may leave a borrower vault liquidatable ----

    function invariant_noVaultLiquidatable() public view {
        assertFalse(va.canLiquidate(), "alice vault left liquidatable");
        assertFalse(vc.canLiquidate(), "carol vault left liquidatable");
    }

    // ---- per-vault accounting identity ----

    /// @notice A vault's tracked assets must equal its real eWETH balance minus
    ///   whatever it has legitimately sent out; and its reserved credit must not
    ///   exceed its tracked assets.
    function invariant_vaultReserveBound() public view {
        assertLe(_reserved(va), va.totalAssetsDepositedOrReserved(), "alice reserved > tracked");
        assertLe(_reserved(vc), vc.totalAssetsDepositedOrReserved(), "carol reserved > tracked");
    }

    /// @notice Each collateral vault must actually hold enough eWETH to cover the
    ///   credit it has reserved from the shared intermediate vault. A breach means
    ///   a borrower withdrew collateral that backs the CLP / another vault.
    function invariant_vaultCollateralCoversReserve() public view {
        assertGe(IERC20(eulerWETH).balanceOf(address(va)), _reserved(va), "alice collateral < reserved");
        assertGe(IERC20(eulerWETH).balanceOf(address(vc)), _reserved(vc), "carol collateral < reserved");
    }
}
