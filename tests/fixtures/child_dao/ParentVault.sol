// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./IChildDao.sol";

/// The DAO shape: withdraw() calls the child DAO, pays the splitter through a
/// low-level call, and only then zeroes the balance. The splitter re-enters
/// through the payout and is paid again from the same, not-yet-zeroed balance.
contract ParentVault {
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
        child.record(msg.sender, amount);
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balanceOf[msg.sender] = 0;
    }

    receive() external payable {}
}
