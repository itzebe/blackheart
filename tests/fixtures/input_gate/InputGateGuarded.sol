pragma solidity ^0.8.0;

contract InputGateGuarded {
    uint public deadline;
    uint public total;
    mapping(address => uint) public balances;

    constructor(uint _deadline) {
        deadline = _deadline;
    }

    function fund(address to) public payable {
        if (!(block.timestamp < deadline && msg.value > 0)) {
            revert();
        }
        balances[to] += msg.value;
        total += msg.value;
    }

    function payout(uint amount) public {
        require(balances[msg.sender] >= amount);
        balances[msg.sender] -= amount;
        total -= amount;
        payable(msg.sender).transfer(amount);
    }
}
