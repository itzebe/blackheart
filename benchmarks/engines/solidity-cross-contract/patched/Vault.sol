// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IStrategy {
    function rebalance(uint256 amount) external;
}

/// The same vault with the strategy fixed at deployment and no delegatecall:
/// replacing it reverts, and execution goes through the strategy's own
/// interface, so the vault's storage is never written by foreign code.
contract Vault {
    address public immutable owner;
    IStrategy public immutable strategy;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    constructor(IStrategy strategy_) {
        owner = msg.sender;
        strategy = strategy_;
    }

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }

    function setStrategy(IStrategy) external pure {
        revert("strategy is immutable");
    }

    function execute(uint256 amount) external {
        strategy.rebalance(amount);
    }
}
