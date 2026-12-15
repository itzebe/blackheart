pragma solidity ^0.8.19;

// The guarded twin: the same deposit, but a deposit that would mint 0 shares
// reverts. The assets never stay in the contract without shares issued.
contract GuardedVault {
    mapping(address => uint256) public shares;
    uint256 public totalShares;
    uint256 public totalAssets = 1000000000000000000;

    function deposit(uint256 assets) external {
        uint256 s = totalShares == 0 ? assets : assets * totalShares / totalAssets;
        require(s > 0, "zero shares");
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
