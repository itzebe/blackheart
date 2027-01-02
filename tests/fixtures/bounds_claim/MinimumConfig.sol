// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract MinimumConfig {
    uint256 public minimum;

    /// @notice `minimum` must be non-zero; a zero minimum would brick the contract.
    function setMinimum(uint256 next) external {
        require(next > 0, "zero");
        minimum = next;
    }
}
