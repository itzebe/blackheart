// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// The recipient is a fixed address, so the actor does not choose the code at
/// the other end: the call is a payment, never a callback.
contract LiteralPayeeBank {
    mapping(address => uint256) public balances;
    uint256 public total;
    address public payee = address(0x000000000000000000000000000000000000dEaD);

    function deposit() public payable {
        balances[msg.sender] += msg.value;
        total += msg.value;
    }

    function pay() public {
        uint256 amount = balances[msg.sender];
        payee.call{value: amount}("");
    }
}
