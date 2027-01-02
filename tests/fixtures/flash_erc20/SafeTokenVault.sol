// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IToken2 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// The guarded twin: one line different -- the payout zeroes the claim, so the
/// same flash-funded attack can only take out what it put in, and the repayment
/// is then uncovered.
contract SafeTokenVault {
    IToken2 public token;
    mapping(address => uint256) public balances;

    constructor(address token_) {
        token = IToken2(token_);
    }

    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount), "pull");
        balances[msg.sender] += amount;
    }

    function withdraw() external {
        uint256 owed = balances[msg.sender];
        balances[msg.sender] = 0;
        require(token.transfer(msg.sender, owed), "pay");
    }
}
