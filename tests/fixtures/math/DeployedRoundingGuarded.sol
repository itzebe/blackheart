// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// @notice The same API with the ceiling it documents.
contract DeployedRoundingGuarded {
    function divUp(uint256 x, uint256 y) public pure returns (uint256 z) {
        require(y > 0, "div by zero");
        z = x / y + (x % y == 0 ? 0 : 1);
    }
}
