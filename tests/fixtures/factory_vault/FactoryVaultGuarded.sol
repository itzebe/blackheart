// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./ChildVaultGuarded.sol";

/// The guarded factory: it deploys the guarded child, whose payout settles the
/// recipient's own claim.
contract FactoryVaultGuarded {
    ChildVaultGuarded public child;

    constructor() {
        child = new ChildVaultGuarded(address(this));
    }

    function forward(address to, uint256 amount) external {
        child.payout(to, amount);
    }

}
