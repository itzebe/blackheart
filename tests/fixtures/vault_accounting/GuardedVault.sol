pragma solidity ^0.8.19;

// The guarded twin: totalAssets is stored accounting a donation cannot move, so
// convertToShares(totalSupply) == totalAssets holds. `donate` rejects a positive
// donation (the vault ignores direct transfers).
contract GuardedVault {
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    uint256 public totalAssets;

    function convertToShares(uint256 assets) public view returns (uint256) {
        uint256 supply = totalSupply;
        if (supply == 0) return assets;
        return assets * supply / totalAssets;
    }

    function deposit(uint256 assets) external {
        uint256 shares = convertToShares(assets);
        balanceOf[msg.sender] += shares;
        totalSupply += shares;
        totalAssets += assets;
    }

    function donate(uint256 assets) external {
        require(assets == 0, "donations disabled");
    }
}
