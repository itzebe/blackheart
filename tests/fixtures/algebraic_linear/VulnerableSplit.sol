// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// `total == pending + settled` is the linear invariant the code relies on.
/// `offer` and `settle` preserve it; `claim` only decrements `pending`, so the
/// total drifts above the two ledgers -- a class no fixed relation family names.
contract VulnerableSplit {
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
        pending -= a; // total is not adjusted: pending + settled < total
    }
}
