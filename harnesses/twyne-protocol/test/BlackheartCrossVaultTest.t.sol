// SPDX-License-Identifier: MIT

pragma solidity ^0.8.28;

import {BlackheartTwoBorrowerBase} from "./BlackheartTwoBorrowerBase.t.sol";
import {EulerCollateralVault} from "src/twyne/EulerCollateralVault.sol";
import {IEVault} from "euler-vault-kit/EVault/IEVault.sol";
import {IEVC} from "ethereum-vault-connector/interfaces/IEthereumVaultConnector.sol";
import {EulerRouter} from "euler-price-oracle/src/EulerRouter.sol";
import {MockPriceOracle} from "euler-vault-kit/../test/mocks/MockPriceOracle.sol";
import {IERC20} from "openzeppelin-contracts/token/ERC20/IERC20.sol";
import {console2} from "forge-std/console2.sol";

/// @notice Cross-borrower / cross-vault value extraction hunt (mission 03, H1–H6).
/// @dev Two borrowers (alice, carol) share ONE intermediate vault; bob is the CLP.
///   Every test measures per-actor and per-vault state, never only aggregate solvency.
contract BlackheartCrossVaultTest is BlackheartTwoBorrowerBase {
    struct VState {
        uint256 totalAssets;
        uint256 maxRelease;
        uint256 c; // user collateral (eWETH)
        uint256 debt; // ivault debt
        uint256 eulerDebt; // external Euler debt (USDC)
        uint256 wethBal; // eWETH held by the CV
        bool liquidatable;
    }

    function _snap(EulerCollateralVault v) internal view returns (VState memory s) {
        s.totalAssets = v.totalAssetsDepositedOrReserved();
        s.maxRelease = v.maxRelease();
        s.c = _userCollateral(v);
        s.debt = _reserved(v);
        s.eulerDebt = v.maxRepay();
        s.wethBal = IERC20(eulerWETH).balanceOf(address(v));
        s.liquidatable = v.canLiquidate();
    }

    // ------------------------------------------------------------------
    // H1 / H2 — cross-borrower accounting contamination
    // ------------------------------------------------------------------

    /// @notice One borrower's full battery of operations must not move the other
    ///   borrower's collateral, debt, external debt, or liquidation status.
    function test_H1_H2_crossContamination_battery() public {
        _seedCredit(CREDIT_LP_AMOUNT);
        EulerCollateralVault va = _openPosition(alice, 2 ether, 800 * 1e6, 9000);
        EulerCollateralVault vc = _openPosition(carol, 2 ether, 800 * 1e6, 9000);

        VState memory before = _snap(vc);

        // alice exercises every unprivileged operation that touches the SHARED pool.
        _deposit(va, alice, 1 ether);
        _borrow(va, alice, 100 * 1e6);
        _repay(va, alice, 50 * 1e6);
        _withdraw(va, alice, 0.1 ether, alice);

        VState memory afterState = _snap(vc);

        // carol's *own* accounting is untouched by alice's activity.
        assertEq(afterState.c, before.c, "carol C contaminated");
        assertEq(afterState.debt, before.debt, "carol ivault debt contaminated");
        assertEq(afterState.eulerDebt, before.eulerDebt, "carol external debt contaminated");
        assertEq(afterState.liquidatable, before.liquidatable, "carol liquidation status contaminated");
        assertEq(afterState.wethBal, before.wethBal, "carol collateral balance contaminated");
    }

    /// @notice The CLP withdrawing credit (shared cash down) must not change a
    ///   borrower's user collateral C — the reserve mechanism preserves C.
    function test_H2_clpWithdrawal_preservesBorrowerC() public {
        _seedCredit(CREDIT_LP_AMOUNT);
        EulerCollateralVault va = _openPosition(alice, 2 ether, 800 * 1e6, 9000);
        uint256 cBefore = _userCollateral(va);

        // bob (CLP) withdraws a large part of the shared pool.
        uint256 bobShares = _intermediate().balanceOf(bob);
        vm.startPrank(bob);
        _intermediate().withdraw(bobShares / 2, bob, bob);
        vm.stopPrank();

        assertEq(_userCollateral(va), cBefore, "CLP withdrawal changed borrower C");
        assertEq(va.canLiquidate(), false, "borrower became liquidatable");
    }

    /// @notice A second CLP depositing credit (shared cash up) must not change a
    ///   borrower's C either — and must not create free collateral for anyone.
    function test_H2_secondClpDeposit_preservesBorrowerC() public {
        _seedCredit(CREDIT_LP_AMOUNT);
        EulerCollateralVault va = _openPosition(alice, 2 ether, 800 * 1e6, 9000);
        uint256 cBefore = _userCollateral(va);

        dealEToken(eulerWETH, eve, 50 ether);
        vm.startPrank(eve);
        IERC20(eulerWETH).approve(address(_intermediate()), type(uint256).max);
        _intermediate().deposit(50 ether, eve);
        vm.stopPrank();

        assertEq(_userCollateral(va), cBefore, "second CLP deposit changed borrower C");
    }

    // ------------------------------------------------------------------
    // H4 — cross-vault withdrawal
    // ------------------------------------------------------------------

    /// @notice A borrower can only withdraw up to their OWN user collateral
    ///   (totalAssets − maxRelease). Attempting more reverts.
    function test_H4_cannotWithdrawReservedOrOthersCollateral() public {
        _seedCredit(CREDIT_LP_AMOUNT);
        // No external borrow: C = totalAssets − maxRelease is the max withdrawable.
        EulerCollateralVault va = _openPosition(alice, 2 ether, 0, 9000);
        EulerCollateralVault vc = _openPosition(carol, 2 ether, 0, 9000);

        uint256 cA = _userCollateral(va);
        uint256 cC = _userCollateral(vc);
        assertGt(cA, 0, "alice has no withdrawable C");

        // alice cannot pull more than her own C (would eat carol's/CLP's backing).
        vm.startPrank(alice);
        vm.expectRevert();
        va.withdraw(cA + 1, alice);
        vm.stopPrank();

        // exactly C is allowed and leaves carol's position untouched.
        _withdraw(va, alice, cA, alice);
        assertEq(_userCollateral(va), 0, "alice did not withdraw her C");
        assertEq(_reserved(va), va.totalAssetsDepositedOrReserved(), "alice left less than CLP claim");
        assertEq(_userCollateral(vc), cC, "carol C changed by alice withdraw");
    }

    /// @notice A foreign account cannot drive a victim's vault at all.
    function test_H4_foreignAccountCannotWithdraw() public {
        _seedCredit(CREDIT_LP_AMOUNT);
        EulerCollateralVault va = _openPosition(alice, 2 ether, 800 * 1e6, 9000);

        vm.startPrank(carol);
        vm.expectRevert();
        va.withdraw(1, carol);
        vm.stopPrank();
    }

    // ------------------------------------------------------------------
    // H5 — liquidation interference
    // ------------------------------------------------------------------

    function _dropWethPrice(uint256 bps) internal {
        address eulerRouter = IEVault(eulerUSDC).oracle();
        uint256 newWethUsd = WETH_USD_PRICE_INITIAL * (100 - bps) / 100;
        vm.startPrank(EulerRouter(eulerRouter).governor());
        EulerRouter(eulerRouter).govSetConfig(eulerWETH, USD, address(mockOracle));
        EulerRouter(eulerRouter).govSetConfig(eulerUSDC, USD, address(mockOracle));
        mockOracle.setPrice(eulerWETH, USD, newWethUsd);
        mockOracle.setPrice(eulerUSDC, USD, USDC_USD_PRICE_INITIAL);
        vm.stopPrank();

        vm.startPrank(oracleRouter.governor());
        oracleRouter.govSetConfig(eulerWETH, USD, address(mockOracle));
        oracleRouter.govSetConfig(eulerUSDC, USD, address(mockOracle));
        mockOracle.setPrice(eulerWETH, USD, newWethUsd);
        mockOracle.setPrice(eulerUSDC, USD, USDC_USD_PRICE_INITIAL);
        vm.stopPrank();
    }

    /// @notice Liquidating borrower A must not change borrower C's collateral,
    ///   debt, or liquidation status. alice is risky; carol is safe.
    function test_H5_liquidationOfOne_doesNotAffectOther() public noGasMetering {
        _seedCredit(CREDIT_LP_AMOUNT);
        // alice: max borrow at the liquidation boundary (becomes liquidatable on a drop).
        EulerCollateralVault va = _openPosition(alice, 5 ether, BORROW_USD_AMOUNT, 8600);
        // carol: conservative position, stays healthy through the same drop.
        EulerCollateralVault vc = _openPosition(carol, 5 ether, BORROW_USD_AMOUNT / 2, 9000);

        vm.warp(block.timestamp + 1);
        _dropWethPrice(7);
        assertTrue(va.canLiquidate(), "alice position not liquidatable");
        assertFalse(vc.canLiquidate(), "carol position unexpectedly liquidatable");

        VState memory cBefore = _snap(vc);

        _internalLiquidate(va, liquidator);

        VState memory cAfter = _snap(vc);
        assertEq(cAfter.c, cBefore.c, "carol C changed by alice liquidation");
        assertEq(cAfter.debt, cBefore.debt, "carol debt changed by alice liquidation");
        assertEq(cAfter.eulerDebt, cBefore.eulerDebt, "carol external debt changed by alice liquidation");
        assertFalse(cAfter.liquidatable, "carol became liquidatable after alice liquidation");
    }

    // ------------------------------------------------------------------
    // H6 — per-actor value conservation
    // ------------------------------------------------------------------

    function _usdWeth(uint256 amt) internal view returns (uint256) {
        if (amt == 0) return 0;
        return eulerOnChain.getQuote(amt, WETH, USD);
    }

    function _usdUsdc(uint256 amt) internal view returns (uint256) {
        if (amt == 0) return 0;
        return eulerOnChain.getQuote(amt, USDC, USD);
    }

    /// @notice Protocol-wide NET value: physical collateral/target assets held by
    ///   every actor + every collateral vault + idle intermediate cash, minus all
    ///   external (Euler) debt. The intermediate vault is a pass-through, so its
    ///   internal debt/claims net out; eWETH is valued 1:1 with WETH (no time warp
    ///   is used in the conservation tests, so the exchange rate is stable).
    function _netValueUSD() internal view returns (int256 net) {
        address[5] memory actors = [alice, carol, bob, liquidator, eve];
        for (uint256 i; i < actors.length; i++) {
            address a = actors[i];
            net += int256(_usdWeth(IERC20(WETH).balanceOf(a)));
            net += int256(_usdWeth(IERC20(eulerWETH).balanceOf(a)));
            net += int256(_usdUsdc(IERC20(USDC).balanceOf(a)));
        }
        // collateral held inside collateral vaults + idle intermediate cash
        EulerCollateralVault[2] memory cvs = [_cv1(), _cv2()];
        for (uint256 i; i < cvs.length; i++) {
            if (address(cvs[i]) == address(0)) continue;
            net += int256(_usdWeth(IERC20(eulerWETH).balanceOf(address(cvs[i]))));
            net -= int256(_usdUsdc(cvs[i].maxRepay()));
        }
        net += int256(_usdWeth(_intermediate().cash()));
    }

    EulerCollateralVault internal _cvA;
    EulerCollateralVault internal _cvC;
    function _cv1() internal view returns (EulerCollateralVault) { return _cvA; }
    function _cv2() internal view returns (EulerCollateralVault) { return _cvC; }

    /// @notice A deterministic sequence across both borrowers creates no net value.
    function test_H6_sequence_noNetValueCreation() public {
        _seedCredit(CREDIT_LP_AMOUNT);
        _cvA = _openPosition(alice, 2 ether, 800 * 1e6, 9000);
        _cvC = _openPosition(carol, 2 ether, 800 * 1e6, 9000);

        int256 netBefore = _netValueUSD();

        _deposit(_cvA, alice, 1 ether);
        _borrow(_cvA, alice, 200 * 1e6);
        _deposit(_cvC, carol, 1 ether);
        _borrow(_cvC, carol, 200 * 1e6);
        _repay(_cvA, alice, 100 * 1e6);
        _withdraw(_cvC, carol, 0.3 ether, carol);

        int256 netAfter = _netValueUSD();
        assertApproxEqAbs(netAfter, netBefore, 1e12, "net value created/destroyed");
    }
}
