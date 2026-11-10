// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title ReentrantBank — an intentionally vulnerable fixture
/// @notice This contract exists ONLY to prove that BLACKHEART's exploit tooling
///         can find, reproduce, and minimise a real vulnerability. It must never
///         be deployed. The bug is the classic checks-effects-interactions
///         violation: `withdraw` sends ether before zeroing the balance.
contract ReentrantBank {
    mapping(address => uint256) public balanceOf;
    uint256 public totalDeposits;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }

    function withdraw() external {
        uint256 amount = balanceOf[msg.sender];
        require(amount > 0, "nothing to withdraw");
        // VULNERABILITY: external call before state update.
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balanceOf[msg.sender] = 0;
        totalDeposits -= amount;
    }

    function totalBalance() external view returns (uint256) {
        return address(this).balance;
    }
}
