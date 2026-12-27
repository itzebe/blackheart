// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// The guarded twin: `payout` settles the recipient's own claim and debits it
/// before the transfer, so no caller can be paid more than it deposited.
contract ChildVaultGuarded {
    address public owner;
    mapping(address => uint256) public balanceOf;
    uint256 public total;

    constructor(address _owner) {
        owner = _owner;
    }

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        total += msg.value;
    }

    function payout(address to, uint256 amount) external {
        require(msg.sender == owner, "not owner");
        require(balanceOf[to] >= amount, "over claim");
        balanceOf[to] -= amount;
        total -= amount;
        (bool ok, ) = to.call{value: amount}("");
        require(ok, "send failed");
    }

}
