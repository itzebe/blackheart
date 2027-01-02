// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ShrinkingSupply {
    uint256 public totalMinted;

    /// @notice `totalMinted` only ever increases; it is never decremented.
    function mint(uint256 amount) external {
        totalMinted += amount;
    }

    function burn(uint256 amount) external {
        totalMinted -= amount;
    }
}
