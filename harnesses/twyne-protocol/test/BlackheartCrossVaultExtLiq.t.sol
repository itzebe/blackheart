// SPDX-License-Identifier: MIT

pragma solidity ^0.8.28;

import {BlackheartTwoBorrowerBase} from "./BlackheartTwoBorrowerBase.t.sol";
import {EulerCollateralVault} from "src/twyne/EulerCollateralVault.sol";
import {IEVault} from "euler-vault-kit/EVault/IEVault.sol";
import {IEVC} from "ethereum-vault-connector/interfaces/IEthereumVaultConnector.sol";
import {EulerRouter} from "euler-price-oracle/src/EulerRouter.sol";
import {IERC20} from "openzeppelin-contracts/token/ERC20/IERC20.sol";
import {console2} from "forge-std/console2.sol";

/// @notice Cross-borrower effects of a full EXTERNAL liquidation + bad-debt
///   socialization on the shared intermediate vault (mission 03, H2/H5/H6).
/// @dev alice is liquidated by Euler; her bad debt is socialized into the shared
///   pool. carol must not have her collateral, debt, or liquidation status moved.
contract BlackheartCrossVaultExtLiq is BlackheartTwoBorrowerBase {
    struct P {
        uint256 c;
        uint256 reserved;
        uint256 eulerDebt;
        uint256 wethBal;
        bool liquidatable;
    }

    function _p(EulerCollateralVault v) internal view returns (P memory p) {
        p.c = _userCollateral(v);
        p.reserved = _reserved(v);
        p.eulerDebt = v.maxRepay();
        p.wethBal = IERC20(eulerWETH).balanceOf(address(v));
        p.liquidatable = v.canLiquidate();
    }

    function _forcePrice(uint256 wethUsd) internal {
        address eulerRouter = IEVault(eulerUSDC).oracle();
        vm.startPrank(EulerRouter(eulerRouter).governor());
        EulerRouter(eulerRouter).govSetConfig(WETH, USD, address(mockOracle));
        EulerRouter(eulerRouter).govSetConfig(USDC, USD, address(mockOracle));
        mockOracle.setPrice(WETH, USD, wethUsd);
        mockOracle.setPrice(USDC, USD, USDC_USD_PRICE_INITIAL);
        vm.stopPrank();

        vm.startPrank(oracleRouter.governor());
        oracleRouter.govSetConfig(eulerWETH, USD, address(mockOracle));
        oracleRouter.govSetConfig(WETH, USD, address(mockOracle));
        mockOracle.setPrice(eulerWETH, USD, wethUsd);
        mockOracle.setPrice(WETH, USD, wethUsd);
        vm.stopPrank();
    }

    /// @notice Replicates the protocol's pre-liquidation setup: a single deposit
    ///   then the maximum borrow allowed by both Twyne and Euler liquidation
    ///   conditions, leaving the position exactly at the liquidation boundary.
    function _openMaxBorrowRisky(address owner, uint256 depositAmount)
        internal
        returns (EulerCollateralVault va)
    {
        uint16 liqLTV = twyneVaultManager.maxTwyneLTVs(intermediateVaultFor[eulerWETH], USDC);
        va = _createVault(owner, liqLTV);
        _deposit(va, owner, depositAmount);

        (uint256 collatScaled,) = IEVault(eulerUSDC).accountLiquidity(address(va), true);
        uint256 borrowAmountUSD1 =
            uint256(twyneVaultManager.externalLiqBuffers(address(va.intermediateVault()), va.targetAsset()))
                * collatScaled / MAXFACTOR;
        uint256 usdcPrice = eulerOnChain.getQuote(1, USDC, USD);
        uint256 borrowAmountUSD2 = eulerOnChain.getQuote(
            va.totalAssetsDepositedOrReserved() * uint256(IEVault(eulerUSDC).LTVBorrow(eulerWETH)) / MAXFACTOR,
            eulerWETH,
            USD
        );
        uint256 borrowAmt = (borrowAmountUSD1 < borrowAmountUSD2 ? borrowAmountUSD1 : borrowAmountUSD2) / usdcPrice;
        _borrow(va, owner, borrowAmt);
    }

    /// @notice alice (max-borrow, risky) is externally liquidated and her bad debt
    ///   socialized; carol (conservative) must be untouched.
    function test_extLiq_socialization_doesNotTouchOtherBorrower() public noGasMetering {
        _seedCredit(CREDIT_LP_AMOUNT);
        EulerCollateralVault va = _openMaxBorrowRisky(alice, COLLATERAL_AMOUNT);
        EulerCollateralVault vc = _openPosition(carol, 5 ether, 2_000_000_000, 9000);

        // alice pushed to the liquidation boundary; carol stays healthy.
        _forcePrice(WETH_USD_PRICE_INITIAL * 3 / 10);

        assertTrue(va.canLiquidate(), "alice not liquidatable");

        vm.warp(block.timestamp + 1); // clear Euler's liquidation cool-off

        // Euler liquidates alice's collateral in full (instantaneous; no further warp).
        dealEToken(eulerWETH, liquidator, 100 ether);
        vm.startPrank(liquidator);
        IEVC(IEVault(eulerWETH).EVC()).enableCollateral(liquidator, eulerWETH);
        IEVC(IEVault(eulerUSDC).EVC()).enableController(liquidator, eulerUSDC);
        IEVault(eulerUSDC).liquidate({
            violator: address(va),
            collateral: eulerWETH,
            repayAssets: type(uint).max,
            minYieldBalance: 0
        });
        vm.stopPrank();
        assertTrue(va.isExternallyLiquidated(), "alice not externally liquidated");

        // Snapshot carol immediately before the socialization batch, so any measured
        // change is attributable to the socialization and not to interest accrual.
        P memory cBefore = _p(vc);
        uint256 bobSharesBefore = _intermediate().balanceOf(bob);

        // handleExternalLiquidation + socialize alice's bad debt on the shared pool.
        vm.startPrank(liquidator);
        evc.enableController(liquidator, address(_intermediate()));
        IEVC.BatchItem[] memory items = new IEVC.BatchItem[](2);
        items[0] = IEVC.BatchItem({
            targetContract: address(va),
            onBehalfOfAccount: liquidator,
            value: 0,
            data: abi.encodeCall(va.handleExternalLiquidation, ())
        });
        items[1] = IEVC.BatchItem({
            targetContract: address(_intermediate()),
            onBehalfOfAccount: liquidator,
            value: 0,
            data: abi.encodeCall(IEVault(address(_intermediate())).liquidate, (address(va), address(va), 0, 0))
        });
        evc.batch(items);
        vm.stopPrank();

        P memory cAfter = _p(vc);

        // carol's own accounting is unchanged by alice's liquidation + socialization.
        assertEq(cAfter.c, cBefore.c, "carol C changed by socialization");
        assertEq(cAfter.reserved, cBefore.reserved, "carol reserved changed by socialization");
        assertEq(cAfter.eulerDebt, cBefore.eulerDebt, "carol external debt changed by socialization");
        assertFalse(cAfter.liquidatable, "carol became liquidatable after socialization");

        // The CLP bears the socialized loss; that is the intended risk, not theft.
        uint256 bobSharesAfter = _intermediate().balanceOf(bob);
        console2.log("bob shares before", bobSharesBefore);
        console2.log("bob shares after", bobSharesAfter);
        console2.log("carol C before", cBefore.c);
        console2.log("carol C after", cAfter.c);
    }

    /// @notice After alice's bad debt is socialized on the shared pool, carol must
    ///   still be able to operate: her collateral is intact and she can withdraw it
    ///   and repay her own loan. A frozen or wrongly-sized position is a real harm.
    function test_extLiq_socialization_poolRemainsLiveForOtherBorrower() public noGasMetering {
        _seedCredit(CREDIT_LP_AMOUNT);
        EulerCollateralVault va = _openMaxBorrowRisky(alice, COLLATERAL_AMOUNT);
        // carol: conservative, well-collateralised; must survive alice's socialization.
        EulerCollateralVault vc = _openPosition(carol, 5 ether, 500 * 1e6, 9000);

        uint256 carolUsdc = IERC20(USDC).balanceOf(carol);
        uint256 carolWeth = IERC20(eulerWETH).balanceOf(carol);

        _forcePrice(WETH_USD_PRICE_INITIAL * 3 / 10);
        assertTrue(va.canLiquidate(), "alice not liquidatable");
        vm.warp(block.timestamp + 1);

        dealEToken(eulerWETH, liquidator, 100 ether);
        vm.startPrank(liquidator);
        IEVC(IEVault(eulerWETH).EVC()).enableCollateral(liquidator, eulerWETH);
        IEVC(IEVault(eulerUSDC).EVC()).enableController(liquidator, eulerUSDC);
        IEVault(eulerUSDC).liquidate({
            violator: address(va),
            collateral: eulerWETH,
            repayAssets: type(uint).max,
            minYieldBalance: 0
        });
        evc.enableController(liquidator, address(_intermediate()));
        IEVC.BatchItem[] memory items = new IEVC.BatchItem[](2);
        items[0] = IEVC.BatchItem({
            targetContract: address(va),
            onBehalfOfAccount: liquidator,
            value: 0,
            data: abi.encodeCall(va.handleExternalLiquidation, ())
        });
        items[1] = IEVC.BatchItem({
            targetContract: address(_intermediate()),
            onBehalfOfAccount: liquidator,
            value: 0,
            data: abi.encodeCall(IEVault(address(_intermediate())).liquidate, (address(va), address(va), 0, 0))
        });
        evc.batch(items);
        vm.stopPrank();

        // carol can still repay her own loan and withdraw her collateral in full.
        uint256 repayAmt = vc.maxRepay();
        _repay(vc, carol, repayAmt);
        uint256 cCarol = _userCollateral(vc);
        assertGt(cCarol, 0, "carol has no collateral after socialization");
        _withdraw(vc, carol, cCarol, carol);

        assertEq(_userCollateral(vc), 0, "carol could not withdraw all her collateral");
        // carol's net eWETH did not decrease (she got her collateral back).
        assertGe(IERC20(eulerWETH).balanceOf(carol), carolWeth, "carol lost eWETH to socialization");
        // carol spent only her own USDC to repay.
        assertLe(IERC20(USDC).balanceOf(carol), carolUsdc, "carol USDC increased unexpectedly");
    }
}
