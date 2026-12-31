// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract OnlyDeposit {
    uint256 public fee;

    function deposit(uint256 amount) external {
        fee += amount;
    }
}
