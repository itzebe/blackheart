// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0;

/// The shape Uniswap V3's `UnsafeMath.divRoundingUp` uses:
/// `z := add(div(x, y), gt(mod(x, y), 0))`. Callers rely on the ceiling, so a
/// floor here under-charges by one unit.
library AssemblyRounding {
    function divRoundingUp(uint256 x, uint256 y) internal pure returns (uint256 z) {
        assembly {
            z := add(div(x, y), gt(mod(x, y), 0))
        }
    }
}
