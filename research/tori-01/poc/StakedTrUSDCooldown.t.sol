// SPDX-License-Identifier: GPL-3.0
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import {console2} from "forge-std/console2.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Burnable} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Burnable.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {StakedTrUSD} from "../../contracts/core/StakedTrUSD.sol";

contract Tk is ERC20, ERC20Burnable {
    constructor() ERC20("trUSD", "trUSD") {}
    function mint(address to, uint256 a) external { _mint(to, a); }
}

/// @notice Cooldown/silo economics under reportLoss, on a real proxy deployment.
contract StakedTrUSDCooldown is Test {
    Tk trusd;
    StakedTrUSD vault;

    address owner = address(0x0A11);
    address rewarder = address(0x0BEEF);
    address a = address(0xAAA);
    address b = address(0xBBB);

    function setUp() public {
        trusd = new Tk();
        StakedTrUSD impl = new StakedTrUSD();
        bytes memory init = abi.encodeCall(StakedTrUSD.initialize, (address(trusd), rewarder, owner));
        vault = StakedTrUSD(address(new ERC1967Proxy(address(impl), init)));

        trusd.mint(a, 1_000e18);
        trusd.mint(b, 1_000e18);
        vm.prank(a); trusd.approve(address(vault), type(uint256).max);
        vm.prank(b); trusd.approve(address(vault), type(uint256).max);
    }

    function _dep(address u, uint256 amt) internal {
        vm.prank(u);
        vault.deposit(amt, u);
    }

    /// @notice A cooldown holder avoids a reported loss entirely; the remaining holder bears it.
    ///         Documented as intended (assets leave totalAssets), not a theft: the canceller
    ///         re-enters at the depressed price with its own assets.
    function test_cooldown_avoidsLoss_and_cancel_isFair() public {
        _dep(a, 100e18);
        _dep(b, 100e18);
        assertEq(vault.totalAssets(), 200e18);

        vm.prank(a);
        vault.cooldownAssets(100e18);
        assertEq(vault.totalAssets(), 100e18, "A left totalAssets");
        assertEq(vault.totalSupply(), 100e18);

        // 5% loss of the 100 still in the vault
        vm.prank(rewarder);
        vault.reportLoss(5e18);
        assertEq(vault.totalAssets(), 95e18);

        // B's value is now 95; A's 100 sits untouched in the silo
        uint256 bVal = vault.convertToAssets(vault.balanceOf(b));
        console2.log("B value after loss:", bVal);
        assertEq(bVal, 95e18);

        // A cancels: re-enters at the depressed price, ends worth exactly 100 (no gain)
        vm.prank(a);
        vault.cancelCooldown();
        uint256 aVal = vault.convertToAssets(vault.balanceOf(a));
        console2.log("A value after cancel:", aVal);
        assertApproxEqAbs(aVal, 100e18, 2, "cancel is fair");

        // A can instead unstake and take 100 out; B keeps 95
        // (checked separately to avoid double-spend of A's cooldown)
    }

    /// @notice cancelCooldown never mints more shares than the cooldown burned.
    function test_cancel_neverProfits() public {
        _dep(a, 500e18);
        _dep(b, 500e18);
        uint256 sharesBefore = vault.balanceOf(a);
        vm.prank(a);
        vault.cooldownAssets(200e18);
        uint256 burned = sharesBefore - vault.balanceOf(a);
        vm.prank(a);
        vault.cancelCooldown();
        uint256 minted = vault.balanceOf(a) - (sharesBefore - burned);
        console2.log("shares burned", burned);
        console2.log("shares minted", minted);
        assertLe(minted, burned, "cancel must not profit");
    }

    /// @notice A full cooldown shrinks totalAssets, and with it the daily loss cap.
    function test_fullCooldown_shrinksLossCap() public {
        _dep(a, 100e18);
        _dep(b, 100e18);
        uint256 capBefore = vault.remainingDailyLoss();
        vm.prank(a);
        vault.cooldownAssets(100e18);
        uint256 capAfter = vault.remainingDailyLoss();
        console2.log("loss cap before cooldown", capBefore);
        console2.log("loss cap after  cooldown", capAfter);
        assertLt(capAfter, capBefore);
        // A loss larger than the shrunken cap is refused even though the protocol holds 200
        vm.prank(rewarder);
        vm.expectRevert();
        vault.reportLoss(capBefore);
    }

    /// @notice MIN_SHARES invariant survives a deposit + cooldown + cancel cycle.
    function test_minShares_holds() public {
        _dep(a, 10e18);
        _dep(b, 10e18);
        assertGe(vault.totalSupply(), 1e18);
        vm.prank(a);
        vault.cooldownAssets(1e18);
        assertGe(vault.totalSupply(), 1e18);
        vm.prank(a);
        vault.cancelCooldown();
        assertGe(vault.totalSupply(), 1e18);
    }
}
