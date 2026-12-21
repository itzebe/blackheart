// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// An AccessControl-shaped vault whose `grantRole` carries no role check: any
/// address can hand itself `MINTER_ROLE` and then mint.
contract RoleVaultGuarded {
    bytes32 public constant MINTER_ROLE = 0x01;
    bytes32 public constant ADMIN_ROLE = 0x02;

    mapping(bytes32 => mapping(address => bool)) public hasRole;
    mapping(address => uint256) public balances;
    uint256 public total;

    constructor() {
        hasRole[ADMIN_ROLE][msg.sender] = true;
    }

    function grantRole(bytes32 role, address account) external {
        require(hasRole[ADMIN_ROLE][msg.sender], "admin");
        hasRole[role][account] = true;
    }

    function revokeRole(bytes32 role, address account) external {
        require(hasRole[ADMIN_ROLE][msg.sender], "admin");
        hasRole[role][account] = false;
    }

    function mint(address to, uint256 amount) external {
        require(hasRole[MINTER_ROLE][msg.sender], "minter");
        balances[to] += amount;
        total += amount;
    }
}
