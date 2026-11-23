// SPDX-License-Identifier: GPL-3.0
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Burnable} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Burnable.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {StakedTrUSD} from "../../contracts/core/StakedTrUSD.sol";
import {PendleYTLock} from "../../contracts/core/PendleYTLock.sol";
import {MockPendleYT} from "../mocks/MockPendleYT.sol";

contract Tk is ERC20, ERC20Burnable {
    constructor() ERC20("trUSD", "trUSD") {}
    function mint(address to, uint256 a) external { _mint(to, a); }
}

/* ============================ strUSD ============================ */

contract VaultHandler is Test {
    StakedTrUSD public vault;
    Tk public trusd;
    address public rewarder;
    address[] public actors;

    constructor(StakedTrUSD v, Tk t, address r, address[] memory a) {
        vault = v; trusd = t; rewarder = r; actors = a;
    }

    function _actor(uint256 s) internal view returns (address) { return actors[s % actors.length]; }

    function deposit(uint256 s, uint96 amt) public {
        address u = _actor(s);
        amt = uint96(bound(amt, 1e18, 1e26));
        trusd.mint(u, amt);
        vm.startPrank(u); trusd.approve(address(vault), amt);
        try vault.deposit(amt, u) {} catch {}
        vm.stopPrank();
    }

    function cooldown(uint256 s, uint96 amt) public {
        address u = _actor(s);
        uint256 mw = vault.maxWithdraw(u);
        if (mw < 2e18) return;
        amt = uint96(bound(amt, 1, mw / 2));
        vm.prank(u); try vault.cooldownAssets(amt) {} catch {}
    }

    function cancel(uint256 s) public {
        address u = _actor(s);
        if (vault.cooldowns(u).underlyingAmount == 0) return;
        vm.prank(u); try vault.cancelCooldown() {} catch {}
    }

    function unstake(uint256 s) public {
        address u = _actor(s);
        if (vault.cooldowns(u).underlyingAmount == 0) return;
        vm.warp(block.timestamp + 8 days);
        vm.prank(u); try vault.unstake(u) {} catch {}
    }

    function transferShares(uint256 s, uint96 amt) public {
        address u = _actor(s);
        address v = _actor(s / 7);
        if (u == v) return;
        uint256 bal = vault.balanceOf(u);
        if (bal == 0) return;
        amt = uint96(bound(amt, 0, bal));
        if (amt == 0) return;
        vm.prank(u); try vault.transfer(v, amt) {} catch {}
    }

    function reward(uint96 amt) public {
        amt = uint96(bound(amt, 1, 1e24));
        trusd.mint(rewarder, amt);
        vm.startPrank(rewarder); trusd.approve(address(vault), amt);
        try vault.transferInRewards(amt) {} catch {}
        vm.stopPrank();
    }

    function loss(uint96 amt) public {
        uint256 cap = vault.remainingDailyLoss();
        if (cap == 0) return;
        amt = uint96(bound(amt, 1, cap));
        vm.prank(rewarder); try vault.reportLoss(amt) {} catch {}
    }
}

contract VaultInvariant is Test {
    StakedTrUSD vault;
    Tk trusd;
    VaultHandler handler;
    address rewarder = address(0x0BEEF);
    address[] actors;

    function setUp() public {
        trusd = new Tk();
        StakedTrUSD impl = new StakedTrUSD();
        vault = StakedTrUSD(address(new ERC1967Proxy(
            address(impl), abi.encodeCall(StakedTrUSD.initialize, (address(trusd), rewarder, address(0x0A11)))
        )));
        actors.push(address(0xA1)); actors.push(address(0xB0)); actors.push(address(0xC0));
        handler = new VaultHandler(vault, trusd, rewarder, actors);
        targetContract(address(handler));
    }

    /// @notice The vault's assets always cover every holder's claim.
    function invariant_solvent() public view {
        uint256 claims;
        for (uint256 i; i < actors.length; ++i) claims += vault.convertToAssets(vault.balanceOf(actors[i]));
        assertLe(claims, vault.totalAssets() + actors.length, "vault insolvent");
    }

    /// @notice The balance always covers the unvested rewards (totalAssets never underflows).
    function invariant_balanceCoversUnvested() public view {
        assertGe(trusd.balanceOf(address(vault)), vault.getUnvestedAmount(), "unvested > balance");
    }

    /// @notice The silo always holds at least every open cooldown.
    function invariant_siloCoversCooldowns() public view {
        uint256 total;
        for (uint256 i; i < actors.length; ++i) total += vault.cooldowns(actors[i]).underlyingAmount;
        assertGe(trusd.balanceOf(vault.silo()), total, "silo underfunded");
    }

    /// @notice MIN_SHARES: supply is 0 or >= 1e18.
    function invariant_minShares() public view {
        uint256 s = vault.totalSupply();
        assertTrue(s == 0 || s >= 1e18, "supply below MIN_SHARES");
    }
}

/* ============================ PendleYTLock ============================ */

contract LockHandler is Test {
    PendleYTLock public lock;
    MockPendleYT public yt;
    address[] public actors;

    constructor(PendleYTLock l, MockPendleYT y, address[] memory a) { lock = l; yt = y; actors = a; }
    function _actor(uint256 s) internal view returns (address) { return actors[s % actors.length]; }

    function deposit(uint256 s, uint96 amt) public {
        address u = _actor(s);
        amt = uint96(bound(amt, 1e6, 1e26));
        yt.mint(u, amt);
        vm.startPrank(u); yt.approve(address(lock), amt);
        try lock.deposit(amt, u) {} catch {}
        vm.stopPrank();
    }

    function withdraw(uint256 s, uint96 amt) public {
        address u = _actor(s);
        uint256 bal = lock.balanceOf(u);
        if (bal == 0) return;
        amt = uint96(bound(amt, 1, bal));
        vm.prank(u); try lock.redeem(amt, u, u) {} catch {}
    }

    function transferShares(uint256 s, uint96 amt) public {
        address u = _actor(s);
        address v = _actor(s / 7);
        if (u == v) return;
        uint256 bal = lock.balanceOf(u);
        if (bal == 0) return;
        amt = uint96(bound(amt, 0, bal));
        if (amt == 0) return;
        vm.prank(u); try lock.transfer(v, amt) {} catch {}
    }

    function accrue(uint96 amt) public {
        amt = uint96(bound(amt, 0, 1e24));
        if (amt == 0) return;
        if (yt.totalSupply() == 0) return;
        try yt.accrueInterest(amt) {} catch {}
    }

    function harvest() public {
        try lock.claimPendleYield() {} catch {}
    }

    function claim(uint256 s) public {
        address u = _actor(s);
        if (lock.claimableYield(u) == 0) return;
        vm.prank(u); try lock.claimYield() {} catch {}
    }
}

contract LockInvariant is Test {
    PendleYTLock lock;
    MockPendleYT yt;
    LockHandler handler;
    address[] actors;

    function setUp() public {
        yt = new MockPendleYT();
        PendleYTLock impl = new PendleYTLock();
        lock = PendleYTLock(address(new ERC1967Proxy(
            address(impl), abi.encodeCall(PendleYTLock.initialize, (address(yt), address(0x0A11), "Locked YT", "lYT"))
        )));
        vm.prank(address(0x0A11)); lock.initializeTimelockAdmin(address(0x71E10C));
        vm.prank(address(0x71E10C)); lock.unpauseWithdrawals();
        actors.push(address(0xA1)); actors.push(address(0xB0)); actors.push(address(0xC0));
        handler = new LockHandler(lock, yt, actors);
        targetContract(address(handler));
    }

    /// @notice The yield reserve is always backed by real SY.
    function invariant_reserveBacked() public view {
        assertLe(lock.reservedYield() + lock.orphanedYield(), IERC20(yt.SY()).balanceOf(address(lock)) + 2, "reserve unbacked");
    }

    /// @notice The locked YT always covers the tracked principal.
    function invariant_principalBacked() public view {
        assertGe(yt.balanceOf(address(lock)), lock.totalAssets(), "principal unbacked");
    }

    /// @notice No user's booked yield can exceed the whole reserve.
    function invariant_bookedWithinReserve() public view {
        uint256 booked;
        for (uint256 i; i < actors.length; ++i) booked += lock.claimableYield(actors[i]);
        assertLe(booked, lock.reservedYield() + 3 * actors.length + 2, "booked exceeds reserve");
    }
}
