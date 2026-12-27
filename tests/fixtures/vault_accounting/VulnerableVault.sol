pragma solidity ^0.8.19;

// The DVDF "Unstoppable" shape: totalAssets is the vault's live balance, so a
// donation moves it without issuing shares. convertToShares(totalSupply) no
// longer equals totalAssets, and the flash-loan check reverts (a denial of
// service). Modelled single-contract with a `donate` op that raises totalAssets.
contract VulnerableVault {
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
        totalAssets += assets;
    }
}
