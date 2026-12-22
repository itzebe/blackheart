// SPDX-License-Identifier: MIT
pragma solidity ^0.4.24;

contract Child {
    address public owner;
    uint public threshold;
    uint public total;
    mapping(address => uint) public balances;

    function Child(address _owner, uint _threshold) {
        owner = _owner;
        threshold = _threshold;
    }

    function deposit(uint amount) {
        require(amount >= threshold);
        balances[msg.sender] += amount;
        total += amount;
    }
}
