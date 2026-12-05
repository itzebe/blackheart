// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract VulnerableOwnable {
    address private _owner;
    uint256 public protectedValue;

    constructor() {
        _owner = msg.sender;
    }

    function owner() external view returns (address) {
        return _owner;
    }

    function touch() external {
        protectedValue += 1;
    }
}

contract SafeOwnable {
    address private _owner;
    uint256 public protectedValue;

    constructor() {
        _owner = msg.sender;
    }

    function owner() external view returns (address) {
        return _owner;
    }

    function touch() external {
        protectedValue += 1;
    }
}
