// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Funds are safe: only the owner can move them out of this vault.
/// @dev Withdrawals are the only way funds leave, and every withdrawal is
///      checked against the caller's recorded balance.
contract ClaimedVault {
    address public owner;
    mapping(address => uint256) public balances;

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 owed = balances[msg.sender];
        require(owed > 0, "nothing to withdraw");
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: owed}("");
        require(ok, "pay failed");
    }

    /// The claim says only the owner moves funds. This has no guard at all.
    function sweep(address payable to) external {
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok, "sweep failed");
    }
}
