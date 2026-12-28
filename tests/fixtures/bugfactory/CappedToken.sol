// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract CappedToken {
    uint256 public totalSupply;
    uint256 public cap = 1000;
    mapping(address => uint256) public balanceOf;

    function mint(uint256 amount) external {
        require(totalSupply + amount <= cap);
        totalSupply += amount;
        balanceOf[msg.sender] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount);
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}
