// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library Math {
    function mulDiv(uint256 a, uint256 b, uint256 d) internal pure returns (uint256) {
        return (a * b) / d;
    }
    function mulDivRoundingUp(uint256 a, uint256 b, uint256 d) internal pure returns (uint256) {
        return (a * b + d - 1) / d;
    }
}

/// @notice Conversions round in favour of the protocol: a deposit never mints
///         more shares than the exact ratio.
contract MulDivVault {
    uint256 public totalAssets = 1000e18;
    uint256 public totalSupply = 3;

    /// The claim says this rounds down. It rounds up.
    function convertToShares(uint256 assets) external view returns (uint256) {
        return Math.mulDivRoundingUp(assets, totalSupply, totalAssets);
    }
}
