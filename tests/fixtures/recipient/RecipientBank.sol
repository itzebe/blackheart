// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// Pays an address the caller stored, before it debits the claim.
contract RecipientBank {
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
        payee.call{value: amount}("");
    }
}
