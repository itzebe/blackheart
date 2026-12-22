pragma solidity ^0.8.0;

contract InputGate {
    uint public deadline;
    uint public total;
    mapping(address => uint) public balances;

    constructor(uint _deadline) {
        deadline = _deadline;
    }

    // The gate is a relation among the model's own inputs: a value and a clock
    // reading bounded by a deployment value. No single-axis sweep opens it.
    function fund(address to) public payable {
        if (!(block.timestamp < deadline && msg.value > 0)) {
            revert();
        }
        balances[to] += msg.value;
        total += msg.value;
    }

    function payout(uint amount) public {
        require(balances[msg.sender] >= amount);
        payable(msg.sender).transfer(amount);
    }
}
