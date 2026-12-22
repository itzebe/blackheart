// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract HolderVaultSafe {
    mapping(address => uint256) public balances;
    uint256 public total;

    modifier onlyHolders() {
        if (balanceOf(msg.sender) == 0) revert();
        _;
    }

    function balanceOf(address who) public view returns (uint256) {
        return balances[who];
    }

    function deposit() public payable {
        balances[msg.sender] += msg.value;
        total += msg.value;
    }

    function withdraw() public onlyHolders {
        uint256 amount = balances[msg.sender];
        balances[msg.sender] = 0;
        total -= amount;
        payable(msg.sender).transfer(amount);
    }
}
