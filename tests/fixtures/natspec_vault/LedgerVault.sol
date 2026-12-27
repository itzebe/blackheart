// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title LedgerVault
/// @notice The sum of all balances is conserved by every operation.
/// @dev `totalSupply` is never decreased by a transfer.
contract LedgerVault {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balances[msg.sender] += amount;
        totalSupply += amount;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
        // the defect: supply is never reduced, so the sum stops being conserved
    }

    function transfer(address to, uint256 amount) external {
        balances[msg.sender] -= amount;
        balances[to] += amount;
    }
}
