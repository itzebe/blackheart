// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// Shares round up (safe for the vault) and assets round down (safe for it too).
contract RoundingVaultGuarded {
    uint256 public totalAssets = 1000000000000000001;
    uint256 public totalShares = 1000000000000000000;

    function roundTrip(uint256 assets) public view returns (uint256) {
        uint256 shares = ceilDiv(assets * totalShares, totalAssets);
        uint256 out = (shares * totalAssets) / totalShares;
        return out;
    }

    function ceilDiv(uint256 x, uint256 y) internal pure returns (uint256) {
        return (x + y - 1) / y;
    }
}
