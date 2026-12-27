// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// An identity registry: it binds a handle to an address and keeps a count.
///
/// It has no balance, no supply, no ether and no owner, so a model that only
/// recognises accounting shapes derives nothing for it -- which is exactly the
/// gap `blackheart funnel` measures. The defect is real and needs none of those
/// shapes: a handle must name *one* address, and this contract lets a second
/// `register` move it and lets `transferIdentity` leave the old binding behind.
contract IdentityRegistry {
    mapping(address => bytes32) public identities;
    mapping(bytes32 => address) public owners;
    uint256 public registered;

    event Registered(address indexed who, bytes32 handle);

    function register(bytes32 handle) external {
        if (identities[msg.sender] == bytes32(0)) {
            registered += 1;
        }
        // Vulnerable: the handle is rebound even when another address holds it.
        identities[msg.sender] = handle;
        owners[handle] = msg.sender;
        emit Registered(msg.sender, handle);
    }

    function transferIdentity(address to) external {
        bytes32 handle = identities[msg.sender];
        require(handle != bytes32(0), "no identity");
        // Vulnerable: the source binding is never cleared, so one handle now
        // names two addresses.
        identities[to] = handle;
    }

    function revoke() external {
        bytes32 handle = identities[msg.sender];
        require(handle != bytes32(0), "no identity");
        delete identities[msg.sender];
        delete owners[handle];
        registered -= 1;
    }
}
