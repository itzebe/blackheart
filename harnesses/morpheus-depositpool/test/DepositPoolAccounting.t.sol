// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

interface IStETH {
    function submit(address referral) external payable;
    function balanceOf(address) external view returns (uint256);
    function approve(address, uint256) external returns (bool);
}

interface IDepositPool {
    function stake(uint256 rewardPoolIndex, uint256 amount, uint128 claimLockEnd, address referrer) external;
    function withdraw(uint256 rewardPoolIndex, uint256 amount) external;
    function getCurrentUserMultiplier(uint256 rewardPoolIndex, address user) external view returns (uint256);
    function getLatestUserReward(uint256 rewardPoolIndex, address user) external view returns (uint256);
    function getReferrerMultiplier(uint256 rewardPoolIndex, address referrer) external view returns (uint256);
    function referrerTiers(uint256 rewardPoolIndex, uint256 i) external view returns (uint256, uint256);
    function getLatestReferrerReward(uint256 rewardPoolIndex, address referrer) external view returns (uint256);
    function referrersData(
        address referrer,
        uint256 i
    ) external view returns (uint256 amountStaked, uint256 virtualAmountStaked, uint256 rate, uint256 pending, uint128 lastClaim);
    function rewardPoolsData(uint256 i) external view returns (uint128 lastUpdate, uint256 rate, uint256 totalVirtual);
    function usersData(
        address user,
        uint256 i
    )
        external
        view
        returns (
            uint128 lastStake,
            uint256 deposited,
            uint256 rate,
            uint256 pendingRewards,
            uint128 claimLockStart,
            uint128 claimLockEnd,
            uint256 virtualDeposited,
            uint128 lastClaim,
            address referrer
        );
}

interface IDistributor {
    function distributeRewards(uint256 rewardPoolIndex) external;
    function getDistributedRewards(uint256 rewardPoolIndex, address pool) external view returns (uint256);
}

/// @notice Read-only accounting check against the live Morpheus stETH DepositPool.
/// The attacker is a fresh address funded by depositing ETH into Lido, which is
/// what any address can do. No state is written on any Morpheus contract.
contract DepositPoolAccountingTest is Test {
    address constant POOL = 0x47176B2Af9885dC6C4575d4eFd63895f7Aaa4790;
    address constant DISTRIBUTOR = 0xDf1AC1AC255d91F5f4B1E3B4Aef57c5350F64C7A;
    address constant STETH = 0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84;
    uint256 constant FORK_BLOCK = 26_637_503;
    uint256 constant PRECISION = 1e25;
    uint128 constant LOCK_END = 2_211_192_000; // 2040-01-26, the multiplier ceiling

    function setUp() public {
        vm.createSelectFork(vm.envString("RPC_URL"), FORK_BLOCK);
    }

    function test_the_weight_accounting_holds_for_an_unprivileged_staker() public {
        address attacker = address(0xA77ACC);
        vm.deal(attacker, 10 ether);

        vm.startPrank(attacker);
        IStETH(STETH).submit{value: 10 ether}(address(0));
        uint256 bal = IStETH(STETH).balanceOf(attacker);
        assertGt(bal, 9.9 ether, "stETH mint failed");
        IStETH(STETH).approve(DISTRIBUTOR, bal);

        (, , uint256 totalVirtualBefore) = IDepositPool(POOL).rewardPoolsData(0);
        (, uint256 rateBefore, ) = IDepositPool(POOL).rewardPoolsData(0);
        uint256 distributedBefore = IDistributor(DISTRIBUTOR).getDistributedRewards(0, POOL);

        // `stake` runs `distributeRewards` first, at this pinned block, with a fresh feed.
        IDepositPool(POOL).stake(0, bal, LOCK_END, address(0));
        vm.stopPrank();

        (, , uint256 totalVirtualAfter) = IDepositPool(POOL).rewardPoolsData(0);
        (, uint256 rateAfter, ) = IDepositPool(POOL).rewardPoolsData(0);
        (, uint256 deposited, , , , , uint256 virtualDeposited, , ) = IDepositPool(POOL).usersData(attacker, 0);
        uint256 multiplier = IDepositPool(POOL).getCurrentUserMultiplier(0, attacker);
        uint256 rewardsDelta = IDistributor(DISTRIBUTOR).getDistributedRewards(0, POOL) - distributedBefore;

        emit log_named_uint("staked", deposited);
        emit log_named_uint("multiplier (1e25 = 1x)", multiplier);
        emit log_named_uint("user virtual", virtualDeposited);
        emit log_named_uint("totalVirtual delta", totalVirtualAfter - totalVirtualBefore);
        emit log_named_uint("rewards distributed inside stake()", rewardsDelta);
        emit log_named_uint("rate delta", rateAfter - rateBefore);
        emit log_named_uint("totalVirtual before the stake", totalVirtualBefore);

        // 1. the denominator moved by exactly this user's weight (no referrer)
        assertEq(totalVirtualAfter - totalVirtualBefore, virtualDeposited, "denominator delta != user weight");

        // 2. the stored weight is the deposit times the multiplier the pool reports
        assertEq(virtualDeposited, (deposited * multiplier) / PRECISION, "stored weight != deposit * multiplier");

        // 3. the multiplier is inside the documented [1x, 10.7x] band
        assertLe(multiplier, 107 * PRECISION / 10, "multiplier above the 10.7x cap");
        assertGe(multiplier, PRECISION, "multiplier below 1x");

        // 4. the distribution that stake() performed moved the rate by exactly
        //    rewards * P / totalVirtual, where totalVirtual is the pre-stake weight
        assertGt(rewardsDelta, 0, "no distribution happened inside stake()");
        assertEq(rateAfter - rateBefore, (rewardsDelta * PRECISION) / totalVirtualBefore, "rate delta != rewards / weight");

        // 5. no over-issuance: the weight that existed during the period claims at
        //    most what was distributed. The newcomer joined after the delta, so the
        //    claimable set is the pre-stake weight.
        uint256 claimableFromDelta = ((rateAfter - rateBefore) * totalVirtualBefore) / PRECISION;
        emit log_named_uint("claimable from this rate delta", claimableFromDelta);
        assertLe(claimableFromDelta, rewardsDelta, "rate grants more than was distributed");

        // 6. a newcomer earns nothing for the period before they staked
        assertEq(IDepositPool(POOL).getLatestUserReward(0, attacker), 0, "newcomer credited retroactively");
    }

    /// @notice A referred stake: the user's +1% is additive on top of the capped lock,
    /// and the referrer's own weight is the referred amount times its tier multiplier.
    function test_the_referral_weights_are_counted_once() public {
        address attacker = address(0xB0B);
        address referrer = address(0x1111);
        vm.deal(attacker, 10 ether);

        vm.startPrank(attacker);
        IStETH(STETH).submit{value: 10 ether}(address(0));
        uint256 bal = IStETH(STETH).balanceOf(attacker);
        IStETH(STETH).approve(DISTRIBUTOR, bal);

        (, , uint256 totalVirtualBefore) = IDepositPool(POOL).rewardPoolsData(0);
        IDepositPool(POOL).stake(0, bal, LOCK_END, referrer);
        vm.stopPrank();

        (, , uint256 totalVirtualAfter) = IDepositPool(POOL).rewardPoolsData(0);
        (, uint256 deposited, , , , , uint256 userVirtual, , address setReferrer) = IDepositPool(POOL).usersData(
            attacker,
            0
        );
        (uint256 refAmount, uint256 refVirtual, , , ) = IDepositPool(POOL).referrersData(referrer, 0);
        // the tier constant the referrer's weight was computed from (not the derived ratio,
        // which double-rounds); 10 stETH referred sits in the 2.5 stETH / 5% tier
        (uint256 tierAmount, uint256 tierMultiplier) = IDepositPool(POOL).referrerTiers(0, 1);
        assertEq(tierAmount, 25 * 1e17, "unexpected tier 1 threshold");
        uint256 refMultiplier = IDepositPool(POOL).getReferrerMultiplier(0, referrer);
        uint256 userMultiplier = IDepositPool(POOL).getCurrentUserMultiplier(0, attacker);

        emit log_named_uint("referred stake", deposited);
        emit log_named_uint("user multiplier (lock cap + 1%)", userMultiplier);
        emit log_named_uint("user virtual", userVirtual);
        emit log_named_uint("referrer amountStaked", refAmount);
        emit log_named_uint("referrer virtual", refVirtual);
        emit log_named_uint("referrer tier multiplier", refMultiplier);
        emit log_named_uint("totalVirtual delta", totalVirtualAfter - totalVirtualBefore);

        assertEq(setReferrer, referrer, "referrer not stored");
        // the user's 1% bonus is additive to the 10.7x lock cap, not absorbed by it
        assertEq(userMultiplier, (107 * PRECISION) / 10 + PRECISION / 100, "user bonus not additive");
        assertEq(userVirtual, (deposited * userMultiplier) / PRECISION, "user weight != deposit * multiplier");
        // the referrer's weight is the referred amount at its tier, counted once
        assertEq(refAmount, deposited, "referrer amountStaked != referred deposit");
        assertEq(refVirtual, (refAmount * tierMultiplier) / PRECISION, "referrer weight != amount * tier");
        // the denominator moved by exactly both weights
        assertEq(
            totalVirtualAfter - totalVirtualBefore,
            userVirtual + refVirtual,
            "denominator delta != user weight + referrer weight"
        );
    }

    /// @notice Two fresh addresses referring each other: what does the ring's weight
    /// per unit of capital look like next to an honest long locker?
    function test_a_mutual_referral_ring_measures_its_weight_per_unit() public {
        address a = address(0xAAA);
        address b = address(0xBBB);
        vm.deal(a, 10 ether);
        vm.deal(b, 10 ether);

        (, , uint256 totalVirtualBefore) = IDepositPool(POOL).rewardPoolsData(0);
        uint256 weightBefore = totalVirtualBefore;

        vm.startPrank(a);
        IStETH(STETH).submit{value: 10 ether}(address(0));
        uint256 balA = IStETH(STETH).balanceOf(a);
        IStETH(STETH).approve(DISTRIBUTOR, balA);
        IDepositPool(POOL).stake(0, balA, LOCK_END, b); // a names b
        vm.stopPrank();

        vm.startPrank(b);
        IStETH(STETH).submit{value: 10 ether}(address(0));
        uint256 balB = IStETH(STETH).balanceOf(b);
        IStETH(STETH).approve(DISTRIBUTOR, balB);
        IDepositPool(POOL).stake(0, balB, LOCK_END, a); // b names a
        vm.stopPrank();

        (, , uint256 totalVirtualAfter) = IDepositPool(POOL).rewardPoolsData(0);
        uint256 capital = balA + balB;
        uint256 ringWeight = totalVirtualAfter - weightBefore;

        emit log_named_uint("capital in the ring", capital);
        emit log_named_uint("weight granted", ringWeight);
        emit log_named_uint("ring weight per unit (1e25 = 1x)", (ringWeight * PRECISION) / capital);
        emit log_named_uint("honest 2040 locker per unit", (107 * PRECISION) / 10);

        // documents the size of the asymmetry; the beneficiary here is a second
        // address the same actor controls, which is the self-referral root cause
        assertGt((ringWeight * PRECISION) / capital, (107 * PRECISION) / 10, "ring is not above the honest cap");
    }
}
