// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// The patched twin: the same routine, and it caps the fee.
contract SafeVault {
    uint256 public fee;

    function deposit(uint256 amount) external {
        fee += amount;
    }

    function setFee(uint256 amount) external {
        require(amount <= 100, "cap");
        fee = amount;
    }
}
