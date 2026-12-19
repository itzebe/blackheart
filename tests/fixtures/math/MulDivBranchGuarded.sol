// SPDX-License-Identifier: MIT
pragma solidity >=0.4.0 <0.8.0;

/// The guarded twin: it refuses the overflow case instead of returning a value
/// it cannot compute, so a caller can never act on a wrapped product.
library MulDivBranchGuarded {
    function mulDiv(uint256 a, uint256 b, uint256 d) internal pure returns (uint256 result) {
        uint256 prod0;
        uint256 prod1;
        assembly {
            let mm := mulmod(a, b, not(0))
            prod0 := mul(a, b)
            prod1 := sub(sub(mm, prod0), lt(mm, prod0))
        }
        require(prod1 == 0, "overflow");
        require(d > 0);
        assembly {
            result := div(prod0, d)
        }
        return result;
    }
}
