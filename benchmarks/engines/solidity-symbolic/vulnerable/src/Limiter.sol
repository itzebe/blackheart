// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// A withdrawal limiter whose published bound is off by one: 101 units is the
/// counterexample. A symbolic engine finds it; an enumeration over "typical"
/// values never would. The property lives on the same contract because Halmos
/// does not model forge-std's deployCode cheatcode.
contract Limiter {
    uint256 public constant CAP = 100;
    mapping(address => uint256) public withdrawn;

    function withdraw(uint256 amount) external {
        uint256 next = withdrawn[msg.sender] + amount;
        require(next <= CAP + 1, "over cap");
        withdrawn[msg.sender] = next;
    }

    function check_never_over_cap(uint256 amount) public {
        try this.withdraw(amount) {
            assert(withdrawn[address(this)] <= CAP);
        } catch {}
    }
}
