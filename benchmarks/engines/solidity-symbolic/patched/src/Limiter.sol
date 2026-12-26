// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// The same limiter with the bound the property states.
contract Limiter {
    uint256 public constant CAP = 100;
    mapping(address => uint256) public withdrawn;

    function withdraw(uint256 amount) external {
        uint256 next = withdrawn[msg.sender] + amount;
        require(next <= CAP, "over cap");
        withdrawn[msg.sender] = next;
    }

    function check_never_over_cap(uint256 amount) public {
        try this.withdraw(amount) {
            assert(withdrawn[address(this)] <= CAP);
        } catch {}
    }
}
