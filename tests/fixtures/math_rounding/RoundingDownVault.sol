pragma solidity ^0.8.19;

// The guarded twin: the same conversion, truncated in the safe direction.
contract RoundingDownVault {
    uint256 public totalSupply;
    uint256 public totalAssets;

    function convertToShares(uint256 assets) public view returns (uint256) {
        require(totalAssets > 0, "no assets");
        uint256 supply = totalSupply;
        if (supply == 0) return assets;
        return assets * supply / totalAssets;
    }

    function deposit(uint256 assets) external returns (uint256 shares) {
        require(assets > 0, "zero");
        shares = convertToShares(assets);
        totalAssets += assets;
        totalSupply += shares;
    }
}
