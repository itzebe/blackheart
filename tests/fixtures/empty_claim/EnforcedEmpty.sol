// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract EnforcedEmpty {
    uint256 public stored;

    /// @notice `stored` must be empty; a set value is rejected.
    function submit(uint256 value) external {
        require(value == 0, "empty");
        stored = value;
    }
}
