pragma solidity ^0.8.19;

// The ERC4626 inflation / "Unstoppable" shape: a vault whose asset total is
// seeded far above its share supply. A 1-wei deposit rounds to 0 shares, the
// shares are not issued, and the assets stay in the contract.
contract VulnerableVault {
    mapping(address => uint256) public shares;
    uint256 public totalShares;
    uint256 public totalAssets = 1000000000000000000;

    function deposit(uint256 assets) external {
        uint256 s = totalShares == 0 ? assets : assets * totalShares / totalAssets;
        shares[msg.sender] += s;
        totalShares += s;
        totalAssets += assets;
    }

    function donate(uint256 assets) external {
        totalAssets += assets;
    }

    function withdraw(uint256 amount) external {
        uint256 s = amount * totalShares / totalAssets;
        require(shares[msg.sender] >= s, "insufficient shares");
        shares[msg.sender] -= s;
        totalShares -= s;
        totalAssets -= amount;
    }
}
