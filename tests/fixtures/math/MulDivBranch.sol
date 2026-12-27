// SPDX-License-Identifier: MIT
pragma solidity >=0.4.0 <0.8.0;

/// A multiply-divide that is correct only while `a * b` fits in 256 bits: the
/// overflow branch falls back to the naive `a * b / d`, which wraps.
library MulDivBranch {
    function mulDiv(uint256 a, uint256 b, uint256 d) internal pure returns (uint256 result) {
        uint256 prod0;
        uint256 prod1;
        assembly {
            let mm := mulmod(a, b, not(0))
            prod0 := mul(a, b)
            prod1 := sub(sub(mm, prod0), lt(mm, prod0))
        }
        if (prod1 == 0) {
            require(d > 0);
            assembly {
                result := div(prod0, d)
            }
            return result;
        }
        require(d > prod1);
        result = a * b / d;
        return result;
    }
}
