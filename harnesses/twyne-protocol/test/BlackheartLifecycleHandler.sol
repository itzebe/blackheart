// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {AaveV3CollateralVault} from "src/twyne/AaveV3CollateralVault.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {MockAaveFeed} from "test/mocks/MockAaveFeed.sol";

/// @notice Unprivileged lifecycle handler. Every action is a real external call
/// from the borrower EOA (or any caller for `rebalance`). Reverting actions are
/// skipped and counted, never treated as failures.
contract TwyneLifecycleHandler is Test {
    AaveV3CollateralVault public vault;
    address public borrower;
    address public usdc;
    address public wrapper;
    address public aavePool;
    address public wethFeed;
    address public debtToken;
    uint256 public lastPrice;

    uint256 public depositCount;
    uint256 public borrowCount;
    uint256 public repayCount;
    uint256 public withdrawCount;
    uint256 public setLTVCount;
    uint256 public rebalanceCount;
    uint256 public priceShockCount;

    constructor(
        AaveV3CollateralVault _vault,
        address _borrower,
        address _usdc,
        address _wrapper,
        address _aavePool,
        address _wethFeed,
        address _debtToken,
        uint256 _price
    ) {
        vault = _vault;
        borrower = _borrower;
        usdc = _usdc;
        wrapper = _wrapper;
        aavePool = _aavePool;
        wethFeed = _wethFeed;
        debtToken = _debtToken;
        lastPrice = _price;
    }

    function deposit(uint256 amt) external {
        amt = bound(amt, 1e15, 5e18);
        deal(wrapper, borrower, amt);
        vm.startPrank(borrower);
        IERC20(wrapper).approve(address(vault), type(uint256).max);
        try vault.deposit(amt) { depositCount++; } catch {}
        vm.stopPrank();
    }

    function withdraw(uint256 amt) external {
        // Adversarial: allow attempting to withdraw ALL tracked assets, so the
        // protocol's own status check (not our bound) is what prevents an
        // insolvency. This makes the solvency invariant non-vacuous.
        uint256 t = vault.totalAssetsDepositedOrReserved();
        if (t == 0) return;
        amt = bound(amt, 0, t);
        vm.startPrank(borrower);
        try vault.withdraw(amt, borrower) { withdrawCount++; } catch {}
        vm.stopPrank();
    }

    function borrow(uint256 amt) external {
        // Adversarial: allow attempting to borrow up to 2x the current max, so
        // the protocol must reject anything that would break solvency.
        uint256 maxB = vault.maxBorrow();
        amt = bound(amt, 0, maxB * 2 + 1e6);
        if (amt == 0) return;
        vm.startPrank(borrower);
        try vault.borrow(amt, borrower) { borrowCount++; } catch {}
        vm.stopPrank();
    }

    function repay(uint256 amt) external {
        uint256 debt = IERC20(debtToken).balanceOf(address(vault));
        if (debt == 0) return;
        amt = bound(amt, 0, debt);
        deal(usdc, borrower, amt);
        vm.startPrank(borrower);
        IERC20(usdc).approve(address(vault), type(uint256).max);
        try vault.repay(amt) { repayCount++; } catch {}
        vm.stopPrank();
    }

    function setLTV(uint256 ltv) external {
        ltv = bound(ltv, 8500, 9300);
        vm.startPrank(borrower);
        try vault.setTwyneLiqLTV(ltv) { setLTVCount++; } catch {}
        vm.stopPrank();
    }

    function rebalance() external {
        try vault.rebalance() { rebalanceCount++; } catch {}
    }

    function priceShock(uint256 pct) external {
        pct = bound(pct, 0, 40);
        uint256 newPrice = lastPrice * (100 - pct) / 100;
        if (newPrice == 0) return;
        MockAaveFeed(wethFeed).setPrice(newPrice);
        lastPrice = newPrice;
        priceShockCount++;
    }

    function totalAssets() external view returns (uint256) {
        return vault.totalAssetsDepositedOrReserved();
    }
    function maxRelease() external view returns (uint256) {
        return vault.maxRelease();
    }
    function canLiquidate() external view returns (bool) {
        return vault.canLiquidate();
    }
    function isExtLiq() external view returns (bool) {
        return vault.isExternallyLiquidated();
    }
}
