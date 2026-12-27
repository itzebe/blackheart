// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// The guarded twin: `claim` moves the total with the pending debit, so the
/// linear invariant `total == pending + settled` holds on every path.
contract GuardedSplit {
    uint256 public pending;
    uint256 public settled;
    uint256 public total;

    function offer(uint256 a) external {
        pending += a;
        total += a;
    }

    function settle(uint256 a) external {
        require(pending >= a);
        pending -= a;
        settled += a;
    }

    function claim(uint256 a) external {
        require(pending >= a);
        pending -= a;
        total -= a;
    }
}
