// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Bank, Attacker} from "../src/Bank.sol";

// Minimal forge cheatcode interface (no forge-std dependency, so the fixture is
// self-contained and works with a bare `forge test`).
interface Vm {
    function deal(address who, uint256 amount) external;
}

/// @notice Proves the fixture bug with a real Foundry test: the attacker ends with more
/// than they deposited, and the bank is left with less than the honest deposit.
contract BankReentrancyTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    function testReentrancyDrainsBank() public {
        Bank bank = new Bank();
        Attacker atk = new Attacker(bank);

        // An honest user deposits 5 ether into the bank.
        vm.deal(address(this), 10 ether);
        (bool ok, ) = address(bank).call{value: 5 ether}(abi.encodeWithSignature("deposit()"));
        require(ok, "honest deposit failed");
        require(address(bank).balance == 5 ether, "bank should hold 5 ether");

        // Attacker deposits 1 ether and reenters to drain the bank.
        vm.deal(address(atk), 1 ether);
        atk.attack{value: 1 ether}();

        require(address(atk).balance > 1 ether, "attacker made no profit");
        require(address(bank).balance < 5 ether, "bank was not drained");
    }
}
