// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// The same contract with the unguarded grant removed: every write to the role
/// table sits behind `onlyRole(ADMIN_ROLE)`, so no unprivileged caller can join
/// a role. The guarded twin of `VulnerableRoles`, differing in one method.
contract GuardedRoles {
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");

    mapping(bytes32 => mapping(address => bool)) private _roles;
    uint256 public totalSupply;

    constructor() {
        _roles[ADMIN_ROLE][msg.sender] = true;
    }

    function hasRole(bytes32 role, address account) public view returns (bool) {
        return _roles[role][account];
    }

    modifier onlyRole(bytes32 role) {
        _checkRole(role);
        _;
    }

    function _checkRole(bytes32 role) internal view virtual {
        _checkRole(role, msg.sender);
    }

    function _checkRole(bytes32 role, address account) internal view virtual {
        if (!hasRole(role, account)) {
            revert Unauthorized(account, role);
        }
    }

    function grantRole(bytes32 role, address account) external onlyRole(ADMIN_ROLE) {
        _roles[role][account] = true;
    }

    function mint(address to, uint256 amount) external onlyRole(MINTER_ROLE) {
        totalSupply += amount;
    }

    error Unauthorized(address account, bytes32 role);
}
