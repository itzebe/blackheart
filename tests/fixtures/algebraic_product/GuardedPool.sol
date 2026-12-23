// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// The guarded twin: every reserve change resyncs `k`, so the constant-product
/// invariant `reserveA * reserveB == k` holds on every path.
contract GuardedPool {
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
        reserveA -= amount;
        k = reserveA * reserveB;
    }
}
