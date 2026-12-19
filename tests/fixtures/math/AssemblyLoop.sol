// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0;

/// A Yul `for` is not read by the translator: it must be a named gap, never a
/// model with the loop silently missing.
library AssemblyLoop {
    function sumTo(uint256 n) internal pure returns (uint256 z) {
        assembly {
            for { let i := 0 } lt(i, n) { i := add(i, 1) } { z := add(z, i) }
        }
    }
}
