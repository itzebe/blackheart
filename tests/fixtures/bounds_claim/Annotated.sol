// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Annotated {
    /// @notice The fee cap. Must be non-zero (zero would brick the contract).
    uint256 public feeCap;

    function setFeeCap(uint256 next) external {
        feeCap = next;
    }
}
