// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./MathLib.sol";

contract Vault {
    mapping(uint8 => uint256) public totalShares;
    mapping(uint8 => uint256) public trancheNav;
    mapping(uint8 => mapping(address => uint256)) public balanceOf;

    function deposit(uint8 t, uint256 amount) external {
        uint256 supply = totalShares[t];
        uint256 nav = trancheNav[t];
        uint256 shares = (supply == 0 || nav == 0) ? amount : Math.mulDiv(amount, supply, nav);
        if (shares == 0) revert();
        balanceOf[t][msg.sender] += shares;
        totalShares[t] = supply + shares;
        trancheNav[t] = nav + amount;
    }
}
