// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// The implementation a proposal asks for: the same behaviour as `Heavy` with
/// the unreadable construct replaced by a declared write, so `invent --verify`
/// can report CLOSED on the twin that closed the gap. A fixture, not a target.
contract Readable {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    uint256 public cursor;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        totalSupply += msg.value;
    }

    function rawOne(uint256 x) external {
        cursor = x;
    }

    function rawTwo(uint256 x) external {
        cursor = x + 1;
    }

    function rawThree(uint256 x) external {
        cursor = x + 2;
    }
}
