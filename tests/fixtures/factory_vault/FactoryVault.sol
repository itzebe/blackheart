// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./ChildVault.sol";

/// The factory. Its constructor deploys the child with itself as owner, so the
/// child's authority comes from the creation, not from a guessed deployment
/// value -- without applying the creation the child's owner is zero and the
/// drain below is unreachable (a false clean).
contract FactoryVault {
    ChildVault public child;

    constructor() {
        child = new ChildVault(address(this));
    }

    function forward(address to, uint256 amount) external {
        child.payout(to, amount);
    }

}
