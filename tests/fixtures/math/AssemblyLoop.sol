// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0;

/// A Yul `for` whose body is assignments is a bounded iteration: the loop is
/// part of the model, capped and reported, never silently missing.
library AssemblyLoop {
    function sumTo(uint256 n) internal pure returns (uint256 z) {
        assembly {
            for { let i := 0 } lt(i, n) { i := add(i, 1) } { z := add(z, i) }
        }
    }
}
