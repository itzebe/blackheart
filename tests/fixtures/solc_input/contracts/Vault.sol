// SPDX-License-Identifier: MIT
pragma solidity 0.8.23;

import {Math} from "@lib/Math.sol";

contract Vault {
    uint256 public total;

    function deposit(uint256 amount) external {
        require(amount > 0, "Vault: zero amount");
        total = Math.add(total, amount);
    }
}
