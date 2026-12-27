// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// The guarded twin: `skew` moves `a` and `c` together, so `a*b == c*d` holds
/// on every path that starts from a seeded pair (where `b == d`).
contract GuardedCross {
    uint256 public a;
    uint256 public b;
    uint256 public c;
    uint256 public d;

    function seed(uint256 x, uint256 y) external {
        a += x;
        b += y;
        c += x;
        d += y;
    }

    function skew(uint256 x) external {
        a += x;
        c += x;
    }
}
