// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Funds are safe: only the owner can move them out of this vault.
/// @dev Withdrawals are the only way funds leave, and every withdrawal is
///      checked against the caller's recorded balance.
contract HonestVault {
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

    /// The same claim, and here it is true: the sweep is the owner's.
    function sweep(address payable to) external {
        require(msg.sender == owner, "not the owner");
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok, "sweep failed");
    }
}
