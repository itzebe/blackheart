// SPDX-License-Identifier: MIT
pragma solidity 0.8.19;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

/// The canonical OpenZeppelin access-control spelling: the role id is a
/// `bytes32` constant built from `keccak256("NAME")`, and the guard is an
/// `onlyRole` modifier that reverts when `hasRole` is false. The payout holds
/// tokens and records no per-actor claim, so an unprivileged caller reaching it
/// is the `outflow` shape.
contract RoleBridge {
    bytes32 internal constant ADMIN = keccak256("ADMIN");

    mapping(bytes32 => mapping(address => bool)) private _roles;
    IERC20 public token;

    constructor(IERC20 _token, address _admin) {
        token = _token;
        _roles[ADMIN][_admin] = true;
    }

    function hasRole(bytes32 role, address who) public view returns (bool) {
        return _roles[role][who];
    }

    function _checkRole(bytes32 role) internal view {
        if (!hasRole(role, msg.sender)) {
            revert();
        }
    }

    modifier onlyRole(bytes32 role) {
        _checkRole(role);
        _;
    }

    function payout(address to, uint256 amount) external onlyRole(ADMIN) {
        token.transfer(to, amount);
    }
}
