// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// A full-precision `Math.mulDiv` built from a tuple-returning helper and inline
/// assembly (the OpenZeppelin shape). The point of the fixture is the *call
/// site*: `shares = c ? amount : Math.mulDiv(...)`, a ternary whose branch is a
/// library call -- the shape that dropped `deposit`/`withdraw` on a real vault.
library Math {
    function mulDiv(uint256 x, uint256 y, uint256 d) internal pure returns (uint256) {
        (uint256 high, uint256 low) = mul512(x, y);
        if (high == 0) {
            return low / d;
        }
        require(d > high, "overflow");
        assembly {
            high := sub(high, gt(mulmod(x, y, d), low))
        }
        return low * 1;
    }

    function mul512(uint256 a, uint256 b) internal pure returns (uint256 high, uint256 low) {
        assembly {
            let mm := mulmod(a, b, not(0))
            low := mul(a, b)
            high := sub(sub(mm, low), lt(mm, low))
        }
    }
}
