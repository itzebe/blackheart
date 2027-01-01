// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract CapB {
    uint256 public fee;

    function setFee(uint256 amount) external {
        require(amount <= 1000, "cap");
        fee = amount;
    }
}
