// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// Iterate while the step still decreases and return the previous value: Newton
/// oscillates by one around sqrt(a), so the last stable iterate is the floor.
contract NewtonSolverGuarded {
    function solve(uint256 a) public pure returns (uint256) {
        if (a == 0) {
            return 0;
        }
        uint256 y = a;
        uint256 previous = a + 1;
        while (y < previous) {
            previous = y;
            y = (y + a / y) / 2;
        }
        return previous;
    }
}
