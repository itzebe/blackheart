// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// The guarded twin: `payout` debits the claim it settles.
/// under an id the desk hands out (starting at 1), its author may not approve
/// it, and `payout` pays the ticket without debiting the claim it settles.
contract TicketDeskGuarded {
    mapping(address => uint256) public credit;
    mapping(uint256 => address) public author;
    mapping(uint256 => uint256) public payoutOf;
    mapping(uint256 => bool) public live;
    mapping(uint256 => uint256) public approvals;
    uint256 public issued;
    uint256 public nextTicket = 1;

    function creditOf(address who) public view returns (uint256) {
        return credit[who];
    }

    function topUp() public payable {
        credit[msg.sender] += msg.value;
        issued += msg.value;
    }

    function create(uint256 value) public {
        if (credit[msg.sender] == 0) revert();
        author[nextTicket] = msg.sender;
        payoutOf[nextTicket] = value;
        live[nextTicket] = true;
        nextTicket += 1;
    }

    function approve(uint256 ticketId) public {
        if (credit[msg.sender] == 0) revert();
        if (!live[ticketId]) revert();
        if (author[ticketId] == msg.sender) revert();
        approvals[ticketId] += 1;
    }

    function payout(uint256 ticketId) public {
        if (!live[ticketId]) revert();
        if (approvals[ticketId] == 0) revert();
        live[ticketId] = false;
        credit[author[ticketId]] -= payoutOf[ticketId];
        issued -= payoutOf[ticketId];
        payable(author[ticketId]).transfer(payoutOf[ticketId]);
    }
}
