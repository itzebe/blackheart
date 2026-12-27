// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// The cross-product invariant `a*b == c*d` (a V2-style `x*y == k*u`) is the
/// pool's maths. `seed` keeps it; `skew` raises one factor alone, so the two
/// products diverge -- a class no linear/ratio/product relation expresses.
contract VulnerableCross {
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
        a += x; // a*b no longer equals c*d
    }
}
