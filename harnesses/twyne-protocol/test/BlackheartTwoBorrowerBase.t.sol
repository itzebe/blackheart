// SPDX-License-Identifier: MIT

pragma solidity ^0.8.28;

import {EulerTestBase} from "./EulerTestBase.t.sol";
import {EulerCollateralVault} from "src/twyne/EulerCollateralVault.sol";
import {IEVault} from "euler-vault-kit/EVault/IEVault.sol";
import {IEVC} from "ethereum-vault-connector/interfaces/IEthereumVaultConnector.sol";
import {IERC20} from "openzeppelin-contracts/token/ERC20/IERC20.sol";

/// @title BlackheartTwoBorrowerBase
/// @notice Two independent borrowers (alice, carol) sharing one intermediate vault.
/// @dev The intermediate vault is a single shared EVault credit pool; each borrower
///   owns a distinct CollateralVault. `bob` is the credit LP. This base exists to
///   test cross-borrower accounting contamination (H1–H6 of mission 03).
contract BlackheartTwoBorrowerBase is EulerTestBase {
    EulerCollateralVault carol_collateral_vault;
    address carol;

    // 8-decimal / 6-decimal normalisation of the shared WETH collateral.
    uint256 internal constant UNIT = 1e18;

    function setUp() public virtual override {
        super.setUp();
        carol = makeAddr("carol_second_borrower");
        vm.deal(carol, 100 ether);
        // Fund carol with the collateral eToken and underlying exactly like the base
        // funds its own characters.
        dealEToken(eulerWETH, carol, INITIAL_DEALT_ETOKEN);
        deal(WETH, carol, INITIAL_DEALT_ERC20);
        deal(USDC, carol, INITIAL_DEALT_ERC20);
    }

    // ------------------------------------------------------------------
    // Actors / views
    // ------------------------------------------------------------------

    function _intermediate() internal view returns (IEVault) {
        return IEVault(intermediateVaultFor[eulerWETH]);
    }

    /// @notice The shared intermediate vault's spendable cash (drives dynamic LTV).
    function _cash() internal view returns (uint256) {
        return _intermediate().cash();
    }

    /// @notice Value in unit of account (USD) of an eWETH amount held by `who`.
    function _wethUsd(address who) internal view returns (uint256) {
        return eulerOnChain.getQuote(IERC20(eulerWETH).balanceOf(who), eulerWETH, USD);
    }

    /// @notice Borrower-owned collateral C for a vault, in collateral units.
    function _userCollateral(EulerCollateralVault v) internal view returns (uint256) {
        uint256 ta = v.totalAssetsDepositedOrReserved();
        uint256 mr = v.maxRelease();
        return ta > mr ? ta - mr : 0;
    }

    /// @notice Intermediate-vault debt attributable to a collateral vault.
    function _reserved(EulerCollateralVault v) internal view returns (uint256) {
        return _intermediate().debtOf(address(v));
    }

    // ------------------------------------------------------------------
    // Vault lifecycle helpers
    // ------------------------------------------------------------------

    function _createVault(address owner, uint256 twyneLTV) internal returns (EulerCollateralVault v) {
        vm.startPrank(owner);
        v = EulerCollateralVault(
            collateralVaultFactory.createEulerCollateralVault({
                _intermediateVault: intermediateVaultFor[eulerWETH],
                _targetVault: eulerUSDC,
                _liqLTV: twyneLTV
            })
        );
        vm.stopPrank();
    }

    function _deposit(EulerCollateralVault v, address owner, uint256 amount) internal {
        vm.startPrank(owner);
        IERC20(eulerWETH).approve(address(v), type(uint256).max);
        IEVC.BatchItem[] memory items = new IEVC.BatchItem[](1);
        items[0] = IEVC.BatchItem({
            targetContract: address(v),
            onBehalfOfAccount: owner,
            value: 0,
            data: abi.encodeCall(v.deposit, (amount))
        });
        evc.batch(items);
        vm.stopPrank();
    }

    function _borrow(EulerCollateralVault v, address owner, uint256 amount) internal {
        vm.startPrank(owner);
        v.borrow(amount, owner);
        vm.stopPrank();
    }

    function _repay(EulerCollateralVault v, address owner, uint256 amount) internal {
        vm.startPrank(owner);
        IERC20(USDC).approve(address(v), type(uint256).max);
        v.repay(amount);
        vm.stopPrank();
    }

    function _withdraw(EulerCollateralVault v, address owner, uint256 amount, address receiver) internal {
        vm.startPrank(owner);
        v.withdraw(amount, receiver);
        vm.stopPrank();
    }

    function _rebalance(EulerCollateralVault v) internal {
        vm.prank(eve);
        v.rebalance();
    }

    // ------------------------------------------------------------------
    // Scenario builder
    // ------------------------------------------------------------------

    /// @notice Seed the shared intermediate vault with CLP liquidity (bob).
    function _seedCredit(uint256 amount) internal {
        vm.startPrank(bob);
        IERC20(eulerWETH).approve(address(_intermediate()), type(uint256).max);
        _intermediate().deposit(amount, bob);
        vm.stopPrank();
    }

    /// @notice Open a fresh position for `owner` on a new collateral vault.
    function _openPosition(address owner, uint256 depositAmount, uint256 borrowAmount, uint256 twyneLTV)
        internal
        returns (EulerCollateralVault v)
    {
        v = _createVault(owner, twyneLTV);
        _deposit(v, owner, depositAmount);
        if (borrowAmount > 0) {
            _borrow(v, owner, borrowAmount);
        }
    }

    /// @notice Internal-liquidation of a vault: transfer ownership to `liquidator`
    ///   and repay the external debt in the same EVC batch.
    function _internalLiquidate(EulerCollateralVault v, address liquidator_) internal {
        uint256 debt = v.maxRepay();
        deal(USDC, liquidator_, debt + 1_000_000);
        dealEToken(eulerWETH, liquidator_, 100 ether);
        vm.startPrank(liquidator_);
        IERC20(USDC).approve(address(v), type(uint256).max);
        IERC20(eulerWETH).approve(address(v), type(uint256).max);
        IEVC.BatchItem[] memory items = new IEVC.BatchItem[](2);
        items[0] = IEVC.BatchItem({
            targetContract: address(v),
            onBehalfOfAccount: liquidator_,
            value: 0,
            data: abi.encodeCall(v.liquidate, ())
        });
        items[1] = IEVC.BatchItem({
            targetContract: address(v),
            onBehalfOfAccount: liquidator_,
            value: 0,
            data: abi.encodeCall(v.repay, (v.maxRepay()))
        });
        evc.batch(items);
        vm.stopPrank();
    }
}
