// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

abstract contract Ownable {
    address internal owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }
}

contract GuardedConfig is Ownable {
    uint256 public fee;

    function setFee(uint256 next) external onlyOwner {
        fee = next;
    }

    function setFeeUnsafe(uint256 next) external {
        fee = next;
    }
}
