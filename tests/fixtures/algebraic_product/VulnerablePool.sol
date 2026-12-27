// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// The constant-product invariant `reserveA * reserveB == k` is the AMM's maths.
/// `addLiquidity` and `sync` keep it; `drain` lowers a reserve without resyncing
/// k, so the pool's product no longer equals its stored invariant.
contract VulnerablePool {
    uint256 public reserveA;
    uint256 public reserveB;
    uint256 public k;

    function addLiquidity(uint256 a, uint256 b) external {
        reserveA += a;
        reserveB += b;
        k = reserveA * reserveB;
    }

    function sync() external {
        k = reserveA * reserveB;
    }

    function drain(uint256 amount) external {
        require(reserveA >= amount);
        reserveA -= amount; // k is not resynced -> reserveA * reserveB != k
    }
}
