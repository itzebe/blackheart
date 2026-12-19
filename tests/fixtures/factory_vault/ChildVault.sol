// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// The child a factory deploys. Its constructor records the factory as the
/// owner, and the factory's own `forward` is unguarded -- so any caller can make
/// the owner call `payout`. `payout` then pays an arbitrary `to` without touching
/// the claim ledger, so one depositor's balance funds another's payout.
contract ChildVault {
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

    // BUG: pays `amount` to `to` without debiting `balanceOf[to]` (or `total`),
    // so a caller can take more than their claim and the last holders absorb it.
    function payout(address to, uint256 amount) external {
        require(msg.sender == owner, "not owner");
        (bool ok, ) = to.call{value: amount}("");
        require(ok, "send failed");
    }

}
