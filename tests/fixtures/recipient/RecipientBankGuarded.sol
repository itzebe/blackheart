// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// The guarded twin: the claim is debited before the payout.
contract RecipientBankGuarded {
    mapping(address => uint256) public balances;
    uint256 public total;
    address public payee;

    function setPayee(address who) public {
        payee = who;
    }

    function deposit() public payable {
        balances[msg.sender] += msg.value;
        total += msg.value;
    }

    function pay() public {
        uint256 amount = balances[msg.sender];
        balances[msg.sender] = 0;
        total -= amount;
        payee.call{value: amount}("");
    }
}
