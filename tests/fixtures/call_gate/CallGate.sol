// SPDX-License-Identifier: MIT
pragma solidity 0.8.19;

contract CallGate {
    mapping(address => bool) public allowed;
    uint256 public secret;

    function allow(address who) public view returns (bool) {
        return allowed[who];
    }

    function setSecret(uint256 v) external {
        require(allow(msg.sender), "not allowed");
        secret = v;
    }

    function setSecretUnsafe(uint256 v) external {
        secret = v;
    }
}
