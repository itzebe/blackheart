// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Lido's shape: the view returns an internal call the model cannot evaluate.
/// The derivation must refuse rather than assert a vacuous relation.
contract OpaqueVault {
    mapping(address => uint256) public shares;
    uint256 internal _issuedShares;

    function getTotalShares() external view returns (uint256) {
        return _getTotalShares();
    }

    function _getTotalShares() internal view returns (uint256) {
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
