// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IThing {
    function f() external;
}

library Lib {
    function g(uint256 a) internal pure returns (uint256) { return a; }
}

abstract contract Base {
    function h() public virtual;
}

contract Concrete is Base {
    function h() public override {}
}
