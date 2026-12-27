pragma solidity ^0.8.19;

// The guarded twin: the same division, corrected to the floor the name promises.
contract FloorDiv {
    function floorDiv(int256 a, int256 b) public pure returns (int256) {
        require(b != 0, "zero");
        int256 q = a / b;
        if ((a % b != 0) && ((a < 0) != (b < 0))) {
            q = q - 1;
        }
        return q;
    }
}
