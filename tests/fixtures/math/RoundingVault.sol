// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// Both conversions round up, so a deposit and an immediate withdrawal returns
/// one wei more than it brought. The exact arithmetic returns exactly the input.
contract RoundingVault {
    uint256 public totalAssets = 1000000000000000001;
    uint256 public totalShares = 1000000000000000000;

    function roundTrip(uint256 assets) public view returns (uint256) {
        uint256 shares = ceilDiv(assets * totalShares, totalAssets);
        uint256 out = ceilDiv(shares * totalAssets, totalShares);
        return out;
    }

    function ceilDiv(uint256 x, uint256 y) internal pure returns (uint256) {
        return (x + y - 1) / y;
    }
}
