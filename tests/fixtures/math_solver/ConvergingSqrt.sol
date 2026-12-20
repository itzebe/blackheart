pragma solidity ^0.8.19;

// The guarded twin: Newton's method run to its fixed point. The loop stops only
// when one more update would not move the result.
contract ConvergingSqrt {
    function sqrt(uint256 a) public pure returns (uint256 z) {
        require(a > 0, "zero");
        z = a;
        while (z > (z + a / z) / 2) {
            z = (z + a / z) / 2;
        }
    }
}
