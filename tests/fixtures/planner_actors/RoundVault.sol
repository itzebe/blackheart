// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// A propose/vote/pay round: the first round id is 1, the creator may not vote
/// on its own round, and `execute` pays the round's amount without debiting the
/// claim it was paid against.
contract RoundVault {
    mapping(address => uint256) public balances;
    mapping(uint256 => address) public creator;
    mapping(uint256 => uint256) public ticket;
    mapping(uint256 => bool) public open;
    mapping(uint256 => uint256) public yes;
    uint256 public total;
    uint256 public nextRound = 1;

    function balanceOf(address who) public view returns (uint256) {
        return balances[who];
    }

    function deposit() public payable {
        balances[msg.sender] += msg.value;
        total += msg.value;
    }

    function open(uint256 amount) public {
        if (balances[msg.sender] == 0) revert();
        creator[nextRound] = msg.sender;
        ticket[nextRound] = amount;
        open[nextRound] = true;
        nextRound += 1;
    }

    function vote(uint256 id) public {
        if (balances[msg.sender] == 0) revert();
        if (!open[id]) revert();
        if (creator[id] == msg.sender) revert();
        yes[id] += 1;
    }

    function execute(uint256 id) public {
        if (!open[id]) revert();
        if (yes[id] == 0) revert();
        open[id] = false;
        payable(creator[id]).transfer(ticket[id]);
    }
}
