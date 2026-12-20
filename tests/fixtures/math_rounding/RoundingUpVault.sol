pragma solidity ^0.8.19;

// ERC-4626 rounding direction: a conversion rounds DOWN, so the depositor never
// receives a share the exact ratio does not cover. This vault rounds UP, so a
// deposit of `assets` mints one share more than the exact maths allows whenever
// the division is inexact -- a defect of the arithmetic, not of any guard, and
// invisible to a search over operations.
contract RoundingUpVault {
    uint256 public totalSupply;
    uint256 public totalAssets;

    function convertToShares(uint256 assets) public view returns (uint256) {
        require(totalAssets > 0, "no assets");
        uint256 supply = totalSupply;
        if (supply == 0) return assets;
        return (assets * supply + totalAssets - 1) / totalAssets;
    }

    function deposit(uint256 assets) external returns (uint256 shares) {
        require(assets > 0, "zero");
        shares = convertToShares(assets);
        totalAssets += assets;
        totalSupply += shares;
    }
}
