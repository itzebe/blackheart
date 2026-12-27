// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

library Constants {
    uint256 internal constant WAD = 1e18;
    function scale(uint256 x) internal pure returns (uint256) { return x * WAD; }
}
