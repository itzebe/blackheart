// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
/// The guarded twin: every reserve change resyncs k, so x*y*z == k holds.
contract GuardedTriple {
    uint256 public x;
    uint256 public y;
    uint256 public z;
    uint256 public k;

    function addLiquidity(uint256 a, uint256 b, uint256 c) external {
        x += a; y += b; z += c;
        k = x * y * z;
    }
    function sync() external { k = x * y * z; }
    function drain(uint256 amount) external {
        require(x >= amount);
        x -= amount;
        k = x * y * z;
    }
}
