// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ScopedSupply {
    uint256 public totalMinted;

    /// @notice `totalMinted` is never decremented on sell.
    function sell(uint256 amount) external {
        totalMinted += amount;
    }

    function burn(uint256 amount) external {
        totalMinted -= amount;
    }
}
