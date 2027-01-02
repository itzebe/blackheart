// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// The defect: an operation credits a ledger and nothing arrives to fund it.
contract CreditVault {
    mapping(address => uint256) public deposits;

    function deposit() external payable {
        deposits[msg.sender] += msg.value;
    }

    function credit(address who, uint256 amount) external {
        deposits[who] += amount;
    }

    function claim() external {
        uint256 owed = deposits[msg.sender];
        deposits[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: owed}("");
        require(ok);
    }
}
