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

/// @notice Fuzz the permissionless paths of StakedTrUSD (deposit, cooldown, cancel,
///         unstake, transfer) and its loss accounting, looking for value creation.
contract StakedTrUSDFuzz is Test {
    Tk trusd;
    StakedTrUSD vault;
    address owner = address(0x0A11);
    address rewarder = address(0x0BEEF);
    address alice = address(0xA1);
    address bob = address(0xB0);

    function setUp() public {
        trusd = new Tk();
        StakedTrUSD impl = new StakedTrUSD();
        bytes memory init = abi.encodeCall(StakedTrUSD.initialize, (address(trusd), rewarder, owner));
        vault = StakedTrUSD(address(new ERC1967Proxy(address(impl), init)));
        trusd.mint(alice, 1e36); trusd.mint(bob, 1e36); trusd.mint(rewarder, 1e36);
        vm.prank(alice); trusd.approve(address(vault), type(uint256).max);
        vm.prank(bob);   trusd.approve(address(vault), type(uint256).max);
        vm.prank(rewarder); trusd.approve(address(vault), type(uint256).max);
    }

    function _dep(address u, uint256 a) internal { vm.prank(u); vault.deposit(a, u); }

    /// @notice cancelCooldown never returns more shares than the cooldown burned,
    ///         and never leaves the caller worth more than before.
    function testFuzz_cancel_noProfit(uint96 a, uint96 x) public {
        a = uint96(bound(a, 1e21, 1e28));
        _dep(alice, a);
        uint256 s0 = vault.balanceOf(alice);
        x = uint96(bound(x, 1, vault.maxWithdraw(alice) / 2));
        vm.prank(alice); vault.cooldownAssets(x);
        uint256 burned = s0 - vault.balanceOf(alice);
        vm.prank(alice); vault.cancelCooldown();
        uint256 minted = vault.balanceOf(alice) - (s0 - burned);
        assertLe(minted, burned, "cancel minted more than burned");
        assertLe(vault.convertToAssets(vault.balanceOf(alice)), a + 1, "cancel created value");
    }

    /// @notice unstake returns exactly the cooldowned amount, never more.
    function testFuzz_unstake_exact(uint96 a, uint96 x) public {
        a = uint96(bound(a, 1e21, 1e28));
        _dep(alice, a);
        x = uint96(bound(x, 1, vault.maxWithdraw(alice) / 2));
        vm.prank(alice); vault.cooldownAssets(x);
        uint256 before = trusd.balanceOf(alice);
        vm.warp(block.timestamp + 7 days);
        vm.prank(alice); vault.unstake(alice);
        assertEq(trusd.balanceOf(alice) - before, x, "unstake not exact");
        assertLe(x, a, "cooldown more than deposited");
    }

    /// @notice A loss reported while rewards vest never raises the share price by more
    ///         than rounding dust. (Unproven in the formal suite.)
    function testFuzz_lossDuringVesting_priceBounded(uint96 stake, uint96 reward, uint96 loss, uint32 dt) public {
        stake = uint96(bound(stake, 1e18, 1e28));
        reward = uint96(bound(reward, 1, 1e28));
        dt = uint32(bound(dt, 0, 8 hours - 1));
        _dep(alice, stake);
        vm.prank(rewarder); vault.transferInRewards(reward);
        vm.warp(block.timestamp + dt);

        uint256 priceBefore = vault.convertToAssets(1e18);
        uint256 cap = vault.remainingDailyLoss();
        if (cap == 0) return;
        loss = uint96(bound(loss, 1, cap));
        vm.prank(rewarder); vault.reportLoss(loss);
        uint256 priceAfter = vault.convertToAssets(1e18);
        assertLe(priceAfter, priceBefore + 2, "loss raised the price");
    }

    /// @notice A loss never increases total value (conservation of loss).
    function testFuzz_loss_neverCreatesValue(uint96 a, uint96 b, uint96 loss) public {
        a = uint96(bound(a, 1e18, 1e28));
        b = uint96(bound(b, 1e18, 1e28));
        _dep(alice, a); _dep(bob, b);
        uint256 valBefore = vault.convertToAssets(vault.balanceOf(alice))
                          + vault.convertToAssets(vault.balanceOf(bob));
        uint256 cap = vault.remainingDailyLoss();
        if (cap == 0) return;
        loss = uint96(bound(loss, 1, cap));
        vm.prank(rewarder); vault.reportLoss(loss);
        uint256 valAfter = vault.convertToAssets(vault.balanceOf(alice))
                         + vault.convertToAssets(vault.balanceOf(bob));
        assertLe(valAfter, valBefore + 2, "loss created value");
    }

    /// @notice Vault solvency: totalAssets always covers the sum of holders' claims,
    ///         after any mix of deposit / cooldown / transfer.
    function testFuzz_solvency(uint96 a, uint96 b, uint96 x, bool xfer) public {
        a = uint96(bound(a, 1e21, 1e28));
        b = uint96(bound(b, 1e21, 1e28));
        _dep(alice, a); _dep(bob, b);
        if (xfer) {
            x = uint96(bound(x, 0, vault.balanceOf(alice)));
            if (x > 0) { vm.prank(alice); vault.transfer(bob, x); }
        } else {
            x = uint96(bound(x, 1, vault.maxWithdraw(alice) / 2));
            vm.prank(alice); vault.cooldownAssets(x);
        }
        uint256 claims = vault.convertToAssets(vault.balanceOf(alice))
                       + vault.convertToAssets(vault.balanceOf(bob));
        assertLe(claims, vault.totalAssets() + 2, "vault insolvent");
        // silo covers every open cooldown
        assertGe(trusd.balanceOf(vault.silo()), vault.cooldowns(alice).underlyingAmount);
    }
}
