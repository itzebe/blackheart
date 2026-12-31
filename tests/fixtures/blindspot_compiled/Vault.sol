// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// The target: `setFee` has no cap. The inline assembly is what the statement
/// model cannot read, so the function is a blind region -- and the bug sits
/// behind it, where the model cannot look.
contract Vault {
    uint256 public fee;

    function deposit(uint256 amount) external {
        fee += amount;
    }

    function setFee(uint256 amount) external {
        assembly { let slot := mload(0x40) mstore(0x40, add(slot, 0x20)) }
        fee = amount;
    }
}
