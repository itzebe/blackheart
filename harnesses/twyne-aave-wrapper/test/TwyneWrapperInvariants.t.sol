// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TwyneWrapperForkBase} from "./TwyneWrapperForkBase.sol";
import {WrapperHandler} from "./WrapperHandler.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IAToken} from "aave-v3/interfaces/IAToken.sol";
import {console2} from "forge-std/console2.sol";

/// @notice Stateful invariant search over the *real* Twyne AaveV3 aToken wrapper
/// on a local mainnet fork. The fuzzer drives arbitrary sequences of
/// deposit / withdraw / donate / cvRebalance and checks properties that must hold
/// for every sequence. Any counterexample Foundry shrinks is a candidate; the
/// independent verifier decides whether it is a vulnerability.
contract TwyneWrapperInvariantsTest is TwyneWrapperForkBase {
    WrapperHandler internal handler;

    function setUp() public override {
        super.setUp();
        handler = new WrapperHandler(wrapper, weth, IERC20(aWETH), AAVE_V3_POOL);
        factory.setIsCollateralVault(address(handler), false);
        // Register the handler's CV so its rebalance path is exercised.
        factory.setIsCollateralVault(handler.cv(), true);
        targetContract(address(handler));
    }

    /// @notice The wrapper must hold enough backed aTokens (scaled) to redeem
    /// every share that is NOT held by a collateral vault. A CV may pull the
    /// aTokens matching its own shares, but nothing beyond that.
    function invariant_remaining_holders_are_backed() public view {
        uint256 supply = wrapper.totalSupply();
        uint256 cvShares = wrapper.balanceOf(handler.cv());
        uint256 required = supply >= cvShares ? supply - cvShares : 0;
        uint256 held = IAToken(aWETH).scaledBalanceOf(address(wrapper));
        assertGe(held, required, "wrapper aTokens do not cover non-CV shares");
    }

    /// @notice The victim's realised value (assets withdrawn + still-redeemable
    /// shares) must never exceed what the victim deposited. No sequence of
    /// other-actor operations may create value for the victim out of nothing.
    function invariant_victim_never_profits() public view {
        uint256 redeemable = wrapper.previewRedeem(wrapper.balanceOf(handler.victim()));
        uint256 realised = handler.victimWithdrawn() + redeemable;
        assertLe(realised, handler.victimDeposited() + 1, "victim realised more than deposited");
    }

    /// @notice totalAssets() is derived from the supply index, so it must stay
    /// consistent with a fresh conversion of the whole supply.
    function invariant_total_assets_consistent() public view {
        uint256 supply = wrapper.totalSupply();
        uint256 derived = supply == 0 ? 0 : wrapper.convertToAssets(supply);
        // totalAssets() == floor(supply * rate / RAY); allow 1 wei of floor drift.
        assertApproxEqAbs(wrapper.totalAssets(), derived, 1, "totalAssets inconsistent with supply");
    }
}
