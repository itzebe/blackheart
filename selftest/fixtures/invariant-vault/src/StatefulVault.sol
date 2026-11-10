// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title StatefulVault — an intentionally broken fixture
/// @notice Exists ONLY to prove BLACKHEART's stateful tooling (echidna, medusa,
///         halmos, mythril) finds a reachable invariant violation. Never deploy.
/// @dev The bug: `withdraw` reduces the caller's balance and sends ether but
///      leaves `totalDeposits` untouched, so the solvency invariant
///      `totalDeposits <= address(this).balance` breaks after any withdrawal.
contract StatefulVault {
    mapping(address => uint256) public balanceOf;
    uint256 public totalDeposits;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "insufficient balance");
        balanceOf[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
        // BUG: totalDeposits is never decremented.
    }

    /// @notice Echidna property: tracked deposits never exceed the real balance.
    function echidna_solvent() public view returns (bool) {
        return totalDeposits <= address(this).balance;
    }
}
