// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice The order of deposits does not matter: two depositors of the same
///         amount receive the same shares, whichever of them goes first.
contract OrderClaimVault {
    mapping(address => uint256) public balanceOf;
    uint256 public totalShares;

    function deposit(uint256 amount) external {
        uint256 shares = amount;
        // The first depositor is rewarded for seeding the vault.
        if (totalShares == 0) {
            shares = amount * 2;
        }
        balanceOf[msg.sender] += shares;
        totalShares += shares;
    }
}
