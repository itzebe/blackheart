// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// The guarded twin: the same clock gate, and the claim is debited before the
/// payout.
contract TimelockBankGuarded {
    mapping(address => uint256) public balances;
    uint256 public total;
    // The deployment-time deadline (base time 1 + one day): the model reads a
    // declared initialiser, and the guard below compares the clock against it.
    uint256 public unlock = 86401;

    function deposit() public payable {
        balances[msg.sender] += msg.value;
        total += msg.value;
    }

    function withdraw(uint256 amount) public {
        require(block.timestamp >= unlock, "locked");
        require(balances[msg.sender] >= amount, "balance");
        balances[msg.sender] -= amount;
        total -= amount;
        payable(msg.sender).transfer(amount);
    }
}
