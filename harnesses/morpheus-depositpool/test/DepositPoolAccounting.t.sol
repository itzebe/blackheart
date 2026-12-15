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
}
