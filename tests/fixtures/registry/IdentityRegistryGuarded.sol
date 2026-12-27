// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// The guarded twin: same external API, one differing decision.
///
/// A handle that another address already holds cannot be rebound, and a
/// transfer clears the source binding before it writes the new one, so the
/// forward binding and its reverse agree after every sequence.
contract IdentityRegistryGuarded {
    mapping(address => bytes32) public identities;
    mapping(bytes32 => address) public owners;
    uint256 public registered;

    event Registered(address indexed who, bytes32 handle);

    function register(bytes32 handle) external {
        require(handle != bytes32(0), "empty handle");
        require(owners[handle] == address(0) || owners[handle] == msg.sender,
                "handle taken");
        if (identities[msg.sender] == bytes32(0)) {
            registered += 1;
        }
        identities[msg.sender] = handle;
        owners[handle] = msg.sender;
        emit Registered(msg.sender, handle);
    }

    function transferIdentity(address to) external {
        bytes32 handle = identities[msg.sender];
        require(handle != bytes32(0), "no identity");
        require(identities[to] == bytes32(0), "target already bound");
        delete identities[msg.sender];
        delete owners[handle];
        identities[to] = handle;
        owners[handle] = to;
    }

    function revoke() external {
        bytes32 handle = identities[msg.sender];
        require(handle != bytes32(0), "no identity");
        delete identities[msg.sender];
        delete owners[handle];
        registered -= 1;
    }
}
