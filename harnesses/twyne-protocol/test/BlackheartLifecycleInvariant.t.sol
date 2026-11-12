// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {AaveTestBase, console2} from "./AaveTestBase.t.sol";
import {AaveV3CollateralVault} from "src/twyne/AaveV3CollateralVault.sol";
import {TwyneLifecycleHandler} from "./BlackheartLifecycleHandler.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IAToken} from "aave-v3/interfaces/IAToken.sol";
import {IEVault} from "euler-vault-kit/EVault/IEVault.sol";
import {IPool as IAaveV3Pool} from "aave-v3/interfaces/IPool.sol";
import {IAaveV3ATokenWrapper} from "src/interfaces/IAaveV3ATokenWrapper.sol";
import {MockAaveFeed} from "test/mocks/MockAaveFeed.sol";
import {IEVC} from "ethereum-vault-connector/interfaces/IEthereumVaultConnector.sol";

/// @notice Stateful invariant fuzz over the real VaultManager/CollateralVault
/// lifecycle — the genuine coverage gap in the protocol's own suite (which has
/// no stateful-invariant tests).
///
/// Invariants asserted after every handler call:
///   INV_A (solvency / no negative equity): totalAssets >= maxRelease
///   INV_B (internal consistency):          totalAssets <= aToken.scaledBalanceOf(vault)
///   INV_C (no phantom external liq):       !isExternallyLiquidated()
///
/// Any sequence that breaks one of these is a real solvency defect.
contract BlackheartLifecycleInvariant is AaveTestBase {
    TwyneLifecycleHandler handler;

    function setUp() public override {
        super.setUp();

        aave_creditDeposit(address(aWETHWrapper));

        vm.startPrank(alice);
        alice_aave_vault = AaveV3CollateralVault(
            collateralVaultFactory.createAaveV3CollateralVault({
                _intermediateVault: intermediateVaultFor[address(aWETHWrapper)],
                _targetVault: aavePool,
                _liqLTV: 9000,
                _targetAsset: USDC
            })
        );
        IERC20(address(aWETHWrapper)).approve(address(alice_aave_vault), type(uint256).max);
        vm.stopPrank();

        // Seed an initial deposit + borrow so the vault is live.
        dealWrapperToken(address(aWETHWrapper), alice, 3e18);
        vm.startPrank(alice);
        IEVC.BatchItem[] memory items = new IEVC.BatchItem[](2);
        items[0] = IEVC.BatchItem(address(alice_aave_vault), alice, 0, abi.encodeCall(alice_aave_vault.deposit, (3e18)));
        items[1] = IEVC.BatchItem(address(alice_aave_vault), alice, 0, abi.encodeCall(alice_aave_vault.borrow, (1_000e6, alice)));
        evc.batch(items);
        vm.stopPrank();

        // Wire the handler.
        (, , address debtToken) = aaveDataProvider.getReserveTokensAddresses(USDC);

        handler = new TwyneLifecycleHandler(
            alice_aave_vault,
            alice,
            USDC,
            address(aWETHWrapper),
            aavePool,
            getAaveOracleFeed(WETH),
            debtToken,
            getAavePrice(WETH)
        );

        targetContract(address(handler));

        bytes4[] memory selectors = new bytes4[](7);
        selectors[0] = TwyneLifecycleHandler.deposit.selector;
        selectors[1] = TwyneLifecycleHandler.withdraw.selector;
        selectors[2] = TwyneLifecycleHandler.borrow.selector;
        selectors[3] = TwyneLifecycleHandler.repay.selector;
        selectors[4] = TwyneLifecycleHandler.setLTV.selector;
        selectors[5] = TwyneLifecycleHandler.rebalance.selector;
        selectors[6] = TwyneLifecycleHandler.priceShock.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
    }

    /// INV_A + INV_B: solvency and internal consistency of the vault.
    function invariant_solvency() public view {
        uint256 total = alice_aave_vault.totalAssetsDepositedOrReserved();
        uint256 release = alice_aave_vault.maxRelease();
        // No negative equity.
        assertGe(total, release, "INV_A: assets below reserved credit");
        // Internal consistency: the vault holds at least the collateral it tracks.
        uint256 aBal = IAToken(IAaveV3ATokenWrapper(address(aWETHWrapper)).aToken()).scaledBalanceOf(address(alice_aave_vault));
        assertLe(total, aBal, "INV_B: tracked assets exceed held aTokens");
    }

    /// INV_C: no phantom external liquidation from ordinary operations.
    function invariant_notExternallyLiquidated() public view {
        assertFalse(alice_aave_vault.isExternallyLiquidated(), "INV_C: unexpectedly externally liquidated");
    }

    /// INV_D: the vault must never be left liquidatable by a successful
    /// operation — this is the protocol's core solvency guarantee, enforced by
    /// `checkVaultStatus` at batch end. A sequence that ends liquidatable is a
    /// real defect (position could be seized below its authorized threshold).
    function invariant_neverLeftLiquidatable() public view {
        assertFalse(alice_aave_vault.canLiquidate(), "INV_D: vault left liquidatable");
    }
}
