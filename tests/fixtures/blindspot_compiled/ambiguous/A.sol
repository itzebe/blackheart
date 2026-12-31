// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract CapA {
    uint256 public fee;

    function setFee(uint256 amount) external {
        require(amount <= 100, "cap");
        fee = amount;
    }
}
