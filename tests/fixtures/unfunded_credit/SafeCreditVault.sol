// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// The guarded twin: a credit is funded by the value that arrived with the call.
contract SafeCreditVault {
    mapping(address => uint256) public deposits;

    function deposit() external payable {
        deposits[msg.sender] += msg.value;
    }

    function credit(address who) external payable {
        deposits[who] += msg.value;
    }

    function claim() external {
        uint256 owed = deposits[msg.sender];
        deposits[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: owed}("");
        require(ok);
    }
}
