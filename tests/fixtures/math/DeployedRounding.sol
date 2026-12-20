// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// @title A division that claims to round up and floors
/// @notice `divUp` is documented as a ceiling and implemented as a floor, so
/// the caller is credited one unit less than it is owed on every inexact
/// division. The guarded twin adds the correction term.
contract DeployedRounding {
    function divUp(uint256 x, uint256 y) public pure returns (uint256 z) {
        require(y > 0, "div by zero");
        z = x / y;
    }
}
