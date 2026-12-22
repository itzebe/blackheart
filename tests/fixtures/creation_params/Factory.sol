// SPDX-License-Identifier: MIT
pragma solidity ^0.4.24;

import "./Child.sol";

contract Factory {
    uint public stamp;

    function deploy(address _owner, uint _threshold) returns (Child child) {
        child = new Child(_owner, _threshold);
        child.deposit(1);
    }

    function deployWithState(address _owner) returns (Child child) {
        return new Child(_owner, stamp);
    }
}
