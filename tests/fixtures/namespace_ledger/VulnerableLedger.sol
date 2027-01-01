// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice A deposit ledger kept inside a namespaced struct, with a donation
/// path that debits a user's balance and credits the reserve but never debits
/// the total -- the Euler EToken desync, in the shape the model reads as
/// `__ns_Ledger`.
contract VulnerableLedger {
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
        // A chained assignment: the right-hand side is evaluated once.
        ledger.reserve = ledger.reserve = ledger.reserve + amount;
    }

    function balanceOf(address who) external view returns (uint256) {
        return ledger.users[who].balance;
    }
}

/// @notice A struct ledger whose mapping holds an elementary value: there is no
/// member to sum, so no conservation claim may be invented for it.
contract PlainShares {
    struct Ledger {
        mapping(address => uint256) shares;
        uint256 total;
    }

    Ledger ledger;

    function deposit(uint256 amount) external {
        ledger.shares[msg.sender] = ledger.shares[msg.sender] + amount;
        ledger.total = ledger.total + amount;
    }
}
