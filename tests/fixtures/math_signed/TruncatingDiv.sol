pragma solidity ^0.8.19;

// The vulnerable twin: Solidity's ``/`` truncates toward zero, which rounds
// **up** for a negative quotient. A caller that reads this as "round down"
// (a debt, a fee, a share) is credited one wei per call -- and the sign of the
// input is the only thing that reaches it, which an unsigned sweep never sees.
contract TruncatingDiv {
    function floorDiv(int256 a, int256 b) public pure returns (int256) {
        require(b != 0, "zero");
        return a / b;
    }
}
