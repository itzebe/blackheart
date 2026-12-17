// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./IChildDao.sol";

/// The guarded twin: withdraw() zeroes the balance before it pays, so a
/// re-entrant withdraw sees nothing left to pay.
contract ParentVaultGuarded {
    mapping(address => uint256) public balanceOf;
    IChildDao public child;

    constructor(address _child) {
        child = IChildDao(_child);
    }

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balanceOf[msg.sender];
        require(amount > 0, "nothing to withdraw");
        balanceOf[msg.sender] = 0;
        child.record(msg.sender, amount);
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
    }

    receive() external payable {}
}
