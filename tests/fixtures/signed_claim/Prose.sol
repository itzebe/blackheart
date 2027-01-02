// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Prose {
    uint256 public factor;

    /// @notice The discount factor is always applied before the settlement step.
    function setFactor(uint256 next) external {
        factor = next;
    }
}
