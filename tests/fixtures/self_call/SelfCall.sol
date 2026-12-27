// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SelfCall {
    mapping(address => uint256) public balances;
    uint256 public total;

    function credit(uint256 amount) external {
        balances[msg.sender] += amount;
        total += amount;
    }

    // The contract calls its own `credit` externally: the credit must land on
    // the contract's own balance, never the actor's.
    function settle() external {
        this.credit(1);
    }

    function selfOnly() external {
        require(msg.sender == address(this), "self");
        total += 100;
    }

    function runSelfOnly() external {
        this.selfOnly();
    }

    function raw() external {
        (bool ok,) = address(this).call("");
        require(ok);
    }
}

contract SelfCallGuarded {
    mapping(address => uint256) public balances;
    uint256 public total;
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function credit(uint256 amount) external {
        balances[msg.sender] += amount;
        total += amount;
    }

    function selfOnly() external {
        require(msg.sender == address(this), "self");
        total += 100;
    }

    // The guarded twin: the wrapper that reaches the self-only action is
    // restricted to the owner, so an unprivileged actor can never trigger it.
    function runSelfOnly() external {
        require(msg.sender == owner, "owner");
        this.selfOnly();
    }
}
