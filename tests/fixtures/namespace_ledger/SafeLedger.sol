// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice The guarded twin of `VulnerableLedger`: the donation debits the
/// total with the user's balance, so the ledger stays the sum it claims to be.
contract SafeLedger {
    struct Entry {
        uint256 balance;
    }

    struct Ledger {
        mapping(address => Entry) users;
        uint256 total;
        uint256 reserve;
    }

    Ledger ledger;

    function deposit(uint256 amount) external {
        ledger.users[msg.sender].balance += amount;
        ledger.total += amount;
    }

    function donate(uint256 amount) external {
        uint256 held = ledger.users[msg.sender].balance;
        require(held >= amount, "insufficient");
        ledger.users[msg.sender].balance = held - amount;
        ledger.reserve = ledger.reserve = ledger.reserve + amount;
        ledger.total = ledger.total - amount;
    }

    function balanceOf(address who) external view returns (uint256) {
        return ledger.users[who].balance;
    }
}
