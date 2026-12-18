// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// A deposit that can only be withdrawn after a deadline, and never debits the
/// claim. The deadline is what makes the drain unreachable in a model with no
/// clock: the guard compares `block.timestamp` against a value stored at deploy.
contract TimelockBank {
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
        payable(msg.sender).transfer(amount);
    }
}
