pragma solidity ^0.8.19;

// The vulnerable twin: the stop test is off by two, so the loop exits while one
// more update would still move the result. The returned value is not the root
// the function claims, and no state-machine search can express that.
contract EarlyStopSqrt {
    function sqrt(uint256 a) public pure returns (uint256 z) {
        require(a > 0, "zero");
        z = a;
        while (z > (z + a / z) / 2 + 2) {
            z = (z + a / z) / 2;
        }
    }
}
