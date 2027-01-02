// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract MarketVolume {
    struct Market {
        uint256 totalVolume;
    }

    mapping(uint256 => Market) public markets;

    function trade(uint256 id, uint256 amount) external {
        markets[id].totalVolume += amount;
    }
}
