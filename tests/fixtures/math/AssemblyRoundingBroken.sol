// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0;

/// The guarded twin's defect: the same signature, a floor instead of a ceiling.
/// `divRoundingUp(1, 2)` returns 0 where the caller expects 1.
library AssemblyRoundingBroken {
    function divRoundingUp(uint256 x, uint256 y) internal pure returns (uint256 z) {
        assembly {
            z := div(x, y)
        }
    }
}
