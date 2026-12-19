// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./ChildVault.sol";

/// A factory whose creation argument is a caller-supplied parameter. The child's
/// constructor state therefore cannot be bound statically; the creation must be
/// reported as a named gap, never modelled with the child left at zero.
contract FactoryVaultUnresolvable {
    ChildVault public child;

    function deploy(address owner_) external {
        child = new ChildVault(owner_);
    }
}
