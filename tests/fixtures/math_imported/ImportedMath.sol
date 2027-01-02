// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {WAD} from "./MathConstants.sol";

library Math {
    function mulDiv(uint256 a, uint256 b, uint256 d) internal pure returns (uint256) {
        return (a * b) / d;
    }
}

/// @notice Conversions round in favour of the protocol: a deposit never mints
///         more shares than the exact ratio.
contract ImportedMath {
    uint256 public b0 = 1000e18;

    function convertToB(uint256 alpha, uint256 supplySum) external view returns (uint256) {
        return b0 + Math.mulDiv(alpha, supplySum, WAD);
    }
}
