// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// A claim ledger held in an array of records rather than a mapping: the
/// withdrawer never proves the record is theirs, and the claim is paid without
/// being debited, so the contract owes more than it holds.
contract VulnerableQueue {
    struct Item { address owner; uint256 owed; }
    Item[] public items;

    function fund() external payable { items.push(Item(msg.sender, msg.value)); }

    function withdraw(uint256 i) external {
        (bool ok,) = msg.sender.call{value: items[i].owed}("");
        require(ok);
    }
}

/// The guarded twin: the record is debited before the payout.
contract SafeQueue {
    struct Item { address owner; uint256 owed; }
    Item[] public items;

    function fund() external payable { items.push(Item(msg.sender, msg.value)); }

    function withdraw(uint256 i) external {
        uint256 owed = items[i].owed;
        items[i].owed = 0;
        (bool ok,) = msg.sender.call{value: owed}("");
        require(ok);
    }
}
