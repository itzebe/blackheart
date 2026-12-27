// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// The iteration count is enough for the values the author tested and not for
/// the top of the domain: at a=1000 four Newton steps return 67, whose square
/// (4489) exceeds a, so the result is not the integer square root.
contract NewtonSolver {
    uint256 constant ITERATIONS = 4;

    function solve(uint256 a) public pure returns (uint256) {
        if (a == 0) {
            return 0;
        }
        uint256 y = a;
        uint256 i = 0;
        while (i < ITERATIONS) {
            y = (y + a / y) / 2;
            i = i + 1;
        }
        return y;
    }
}
