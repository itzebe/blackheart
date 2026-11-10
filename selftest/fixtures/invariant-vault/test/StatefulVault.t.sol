// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {StatefulVault} from "../src/StatefulVault.sol";

interface Vm {
    function deal(address, uint256) external;
}

/// @notice Symbolic check (halmos) of the vault's solvency invariant.
/// @dev Deliberately does NOT import forge-std: its Test base pulls in the
///      `deployCode` cheatcode, which halmos does not support. The one cheatcode
///      used (deal, to give the test contract ether) is declared inline.
///      halmos should report a counterexample: a deposit then withdraw leaves
///      totalDeposits > address(this).balance.
contract StatefulVaultSymbolicTest {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    StatefulVault internal vault;

    function setUp() public {
        vault = new StatefulVault();
    }

    // withdraw sends ether back to the caller; without this the transfer reverts.
    receive() external payable {}

    function check_solvency(uint256 amount) public {
        require(amount > 0 && amount < 1e18, "range");
        vm.deal(address(this), amount);
        vault.deposit{value: amount}();
        vault.withdraw(amount);
        assert(vault.totalDeposits() <= address(vault).balance);
    }
}
