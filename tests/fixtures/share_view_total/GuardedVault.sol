// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// The guarded twin lowers the issued total with the holder's shares.
contract GuardedVault {
    mapping(address => uint256) public shares;
    uint256 internal _issuedShares;

    function getTotalShares() external view returns (uint256) {
        return _issuedShares;
    }

    function deposit(uint256 amount) external {
        shares[msg.sender] += amount;
        _issuedShares += amount;
    }

    function withdraw(uint256 amount) external {
        shares[msg.sender] -= amount;
        _issuedShares -= amount;
    }
}
