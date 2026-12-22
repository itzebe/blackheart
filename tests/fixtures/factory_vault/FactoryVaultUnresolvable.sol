// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./ChildVault.sol";

/// A factory whose creation arguments the model cannot bind to a value.
///
/// `deploy` passes a caller-supplied authority: the caller chooses it, so the
/// child's `owner` is left at the third-party default and the choice is named --
/// never guessed, because a guessed owner would hand the caller a privilege the
/// deployment did not give it. `deployConfigured` passes the factory's own state,
/// which is genuinely unreadable statically, so that creation is a named gap and
/// the run is `INCOMPLETE`.
contract FactoryVaultUnresolvable {
    ChildVault public child;
    address public configured;

    function deploy(address owner_) external {
        child = new ChildVault(owner_);
    }

    function deployConfigured() external {
        child = new ChildVault(configured);
    }
}
