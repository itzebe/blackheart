// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// The total is exposed by a view and named nothing the ledger hints at
/// (`_issuedShares`), so a name-based pairing derives no conservation here.
/// `withdraw` burns the holder's shares but never lowers the issued total.
contract VulnerableVault {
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
    }
}
