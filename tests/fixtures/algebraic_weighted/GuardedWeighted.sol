// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// The guarded twin: every reserve change resyncs k, so x*x*y == k holds.
contract GuardedWeighted {
    uint256 public x;
    uint256 public y;
    uint256 public k;

    function addLiquidity(uint256 a, uint256 b) external {
        x += a;
        y += b;
        k = x * x * y;
    }

    function sync() external {
        k = x * x * y;
    }

    function drain(uint256 amount) external {
        require(x >= amount);
        x -= amount;
        k = x * x * y;
    }
}
