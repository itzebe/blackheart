// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Plain contract (no forge-std) so Halmos symbolic execution can verify it.
contract Counter {
    uint256 public count;

    function increment(uint256 x) external {
        require(x < 10, "too big");
        count += x;
    }

    function check_never_exceeds_10() external view {
        assert(count <= 10);
    }
}
