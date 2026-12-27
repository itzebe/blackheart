// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// A Balancer-style weighted pool: the invariant is `x*x*y == k` (a 2:1 weighting),
/// which no linear/ratio/product/cross/triple family expresses. `addLiquidity` and
/// `sync` keep it; `drain` lowers one reserve without resyncing k.
contract VulnerableWeighted {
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
        x -= amount; // k is not resynced -> x*x*y != k
    }
}
