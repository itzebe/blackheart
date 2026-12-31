// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice The tree's own source. `Vault` is deployed beside it and its source
/// is not in this tree, so it is a closed component `ways --deep` reads from
/// bytecode.
contract Guard {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function setOwner(address next) external {
        require(msg.sender == owner, "not owner");
        owner = next;
    }
}
