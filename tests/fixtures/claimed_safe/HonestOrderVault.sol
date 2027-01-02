// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice The order of deposits does not matter: two depositors of the same
///         amount receive the same shares, whichever of them goes first.
contract HonestOrderVault {
    mapping(address => uint256) public balanceOf;
    uint256 public totalShares;

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalShares += amount;
    }
}
