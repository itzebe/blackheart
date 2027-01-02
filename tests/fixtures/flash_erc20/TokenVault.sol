// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IToken {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// The defect: `withdraw` pays the balance and never zeroes it, so the same
/// deposit can be taken out again -- and again.
contract TokenVault {
    IToken public token;
    mapping(address => uint256) public balances;

    constructor(address token_) {
        token = IToken(token_);
    }

    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount), "pull");
        balances[msg.sender] += amount;
    }

    function withdraw() external {
        uint256 owed = balances[msg.sender];
        require(token.transfer(msg.sender, owed), "pay");
        // the missing `balances[msg.sender] = 0;`
    }
}
