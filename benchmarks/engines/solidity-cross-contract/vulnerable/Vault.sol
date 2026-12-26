// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// A vault that delegates execution to a strategy. Anyone may replace the
/// strategy, so any caller can make the vault run code that writes its own
/// storage -- the cross-contract trust failure, not a bug inside one function.
contract Vault {
    address public strategy;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }

    function setStrategy(address next) external {
        strategy = next;
    }

    function execute(bytes calldata data) external {
        (bool ok, ) = strategy.delegatecall(data);
        require(ok, "strategy failed");
    }
}
