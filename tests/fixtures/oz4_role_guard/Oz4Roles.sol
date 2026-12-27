// SPDX-License-Identifier: MIT
pragma solidity 0.8.19;

// The OpenZeppelin 4.x shape, reproduced: `_checkRole` builds its revert
// message with a library call (`Strings.toHexString`) and forwards through a
// one-argument overload that calls `_checkRole(role, _msgSender())`.
library Strings {
    function toHexString(address account) internal pure returns (string memory) {
        return "0x0";
    }
}

contract AccessControl {
    mapping(bytes32 => mapping(address => bool)) private _roles;

    modifier onlyRole(bytes32 role) {
        _checkRole(role);
        _;
    }

    function _checkRole(bytes32 role) internal view {
        _checkRole(role, msg.sender);
    }

    function _checkRole(bytes32 role, address account) internal view {
        if (!hasRole(role, account)) {
            revert(
                string(
                    abi.encodePacked(
                        "AccessControl: account ",
                        Strings.toHexString(account),
                        " is missing role"
                    )
                )
            );
        }
    }

    function hasRole(bytes32 role, address account) public view returns (bool) {
        return _roles[role][account];
    }
}

contract Oz4Vault is AccessControl {
    bytes32 internal constant ADMIN = keccak256("ADMIN");
    uint256 public fee;

    function setFee(uint256 value) external onlyRole(ADMIN) {
        fee = value;
    }

    function setFeeUnsafe(uint256 value) external {
        fee = value;
    }
}
