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
contract HonestMulDivVault {
    uint256 public totalAssets = 1000e18;
    uint256 public totalSupply = 3;

    /// The same claim, and here it is true.
    function convertToShares(uint256 assets) external view returns (uint256) {
        return Math.mulDiv(assets, totalSupply, totalAssets);
    }
}
