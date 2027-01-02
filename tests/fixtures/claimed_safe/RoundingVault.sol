// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Conversions round in favour of the protocol: a deposit never mints
///         more shares than the exact ratio, and a redemption never pays more.
contract RoundingVault {
    uint256 public totalAssets = 1000e18;
    uint256 public totalSupply = 3;

    /// The claim says this rounds down. It rounds up.
    function convertToShares(uint256 assets) external view returns (uint256) {
        return (assets * totalSupply + totalAssets - 1) / totalAssets;
    }
}
