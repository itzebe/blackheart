// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title LedgerVaultGuard
/// @notice The guarded twin of LedgerVault: withdraw also reduces the supply,
///         so the sum of balances stays equal to totalSupply.
contract LedgerVaultGuard {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balances[msg.sender] += amount;
        totalSupply += amount;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
        totalSupply -= amount;
    }

    function transfer(address to, uint256 amount) external {
        balances[msg.sender] -= amount;
        balances[to] += amount;
    }
}
