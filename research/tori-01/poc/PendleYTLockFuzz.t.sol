// SPDX-License-Identifier: GPL-3.0
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import {console2} from "forge-std/console2.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {PendleYTLock} from "../../contracts/core/PendleYTLock.sol";
import {MockPendleYT} from "../mocks/MockPendleYT.sol";

/// @notice Fuzz the permissionless paths of PendleYTLock (deposit, withdraw, transfer,
///         claimYield) and its yield reserve, looking for over-claim or insolvency.
contract PendleYTLockFuzz is Test {
    MockPendleYT yt;
    IERC20 sy;
    PendleYTLock lock;

    address admin = address(0xA11CE);
    address timelock = address(0x71E10C);
    address alice = address(0xA1);
    address bob = address(0xB0B);

    function setUp() public {
        yt = new MockPendleYT();
        sy = IERC20(yt.SY());
        PendleYTLock impl = new PendleYTLock();
        lock = PendleYTLock(address(new ERC1967Proxy(
            address(impl), abi.encodeCall(PendleYTLock.initialize, (address(yt), admin, "Locked YT", "lYT"))
        )));
        vm.prank(admin); lock.initializeTimelockAdmin(timelock);
        vm.prank(timelock); lock.unpauseWithdrawals();
        vm.prank(alice); yt.approve(address(lock), type(uint256).max);
        vm.prank(bob);   yt.approve(address(lock), type(uint256).max);
    }

    function _lock(address who, uint256 amount) internal returns (uint256) {
        yt.mint(who, amount);
        vm.prank(who);
        return lock.deposit(amount, who);
    }

    function _reserveBacked() internal view {
        assertLe(lock.reservedYield() + lock.orphanedYield(), sy.balanceOf(address(lock)) + 1, "reserve unbacked");
        assertLe(yt.balanceOf(address(lock)) + 1, type(uint256).max);
        assertGe(yt.balanceOf(address(lock)), lock.totalAssets(), "principal unbacked");
    }

    /// @notice Total yield claimed never exceeds the interest that actually arrived.
    function testFuzz_noOverclaim(uint96 a, uint96 b, uint96 y1, uint96 y2) public {
        a = uint96(bound(a, 1e6, 1e28));
        b = uint96(bound(b, 1e6, 1e28));
        y1 = uint96(bound(y1, 0, 1e26));
        y2 = uint96(bound(y2, 0, 1e26));
        _lock(alice, a); _lock(bob, b);

        uint256 arrived;
        if (y1 > 0) { yt.accrueInterest(y1); arrived += y1; lock.claimPendleYield(); }
        if (y2 > 0) { yt.accrueInterest(y2); arrived += y2; lock.claimPendleYield(); }
        _reserveBacked();

        uint256 claimed;
        if (lock.claimableYield(alice) > 0) { vm.prank(alice); claimed += lock.claimYield(); }
        if (lock.claimableYield(bob)   > 0) { vm.prank(bob);   claimed += lock.claimYield(); }
        assertLe(claimed, arrived + 2, "claimed more than arrived");
        _reserveBacked();
    }

    /// @notice Lock then withdraw returns at most the principal, and never more than arrived.
    function testFuzz_roundTrip_noProfit(uint96 a, uint96 y) public {
        a = uint96(bound(a, 1e6, 1e28));
        y = uint96(bound(y, 0, 1e26));
        uint256 shares = _lock(alice, a);
        if (y > 0) { yt.accrueInterest(y); lock.claimPendleYield(); }
        uint256 claimed;
        if (lock.claimableYield(alice) > 0) { vm.prank(alice); claimed = lock.claimYield(); }

        vm.prank(alice); uint256 out = lock.redeem(shares, alice, alice);
        assertLe(out, a, "withdrew more principal than deposited");
        assertLe(out + claimed, a + y + 2, "round trip profited");
        _reserveBacked();
    }

    /// @notice Moving shares to a fresh address does not reset the yield checkpoint.
    function testFuzz_transfer_noCheckpointReset(uint96 a, uint96 y) public {
        a = uint96(bound(a, 1e6, 1e28));
        y = uint96(bound(y, 0, 1e26));
        uint256 shares = _lock(alice, a);
        if (y > 0) { yt.accrueInterest(y); lock.claimPendleYield(); }

        vm.prank(alice); lock.transfer(bob, shares);
        uint256 bobClaim = lock.claimableYield(bob);
        assertLe(bobClaim, y + 2, "transferee over-claims");

        uint256 claimed;
        if (bobClaim > 0) { vm.prank(bob); claimed = lock.claimYield(); }
        assertLe(claimed, y + 2, "transferee claimed more than arrived");
        _reserveBacked();
    }

    /// @notice The reserve stays backed after a deposit, a harvest and a withdrawal.
    function testFuzz_reserveBacked(uint96 a, uint96 b, uint96 y) public {
        a = uint96(bound(a, 1e6, 1e28));
        b = uint96(bound(b, 1e6, 1e28));
        y = uint96(bound(y, 0, 1e26));
        uint256 sa = _lock(alice, a);
        _lock(bob, b);
        if (y > 0) { yt.accrueInterest(y); lock.claimPendleYield(); }
        vm.prank(alice); lock.redeem(sa, alice, alice);
        _reserveBacked();
    }
}
