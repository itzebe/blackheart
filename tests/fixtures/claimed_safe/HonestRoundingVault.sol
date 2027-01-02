// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Conversions round in favour of the protocol: a deposit never mints
///         more shares than the exact ratio, and a redemption never pays more.
contract HonestRoundingVault {
    uint256 public totalAssets = 1000e18;
    uint256 public totalSupply = 3;

    /// The same claim, and here it is true.
    function convertToShares(uint256 assets) external view returns (uint256) {
        return (assets * totalSupply) / totalAssets;
    }
}
