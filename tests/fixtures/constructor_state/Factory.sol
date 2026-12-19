// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Ledger {
    mapping(address => uint256) public balances;
    uint256 public total;

    function credit(address who, uint256 amount) external {
        balances[who] += amount;
        total += amount;
    }
}

contract Factory {
    Ledger public ledger;
    address public owner;
    uint256 public fee;
    uint256 public deadline;
    uint256 public unreadable;

    constructor(uint256 _fee, uint256 _deadline) {
        owner = msg.sender;
        ledger = new Ledger();
        fee = _fee;
        deadline = _deadline;
        unreadable = block.number * 2;
    }

    function setOwner(address next) external {
        owner = next;
    }

    function deposit(uint256 amount) external {
        ledger.credit(msg.sender, amount);
    }

    function isOpen() internal view returns (bool) {
        return block.timestamp < deadline;
    }

    function settle() external {
        require(isOpen());
        fee = 0;
    }
}
