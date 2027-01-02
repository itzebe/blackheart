// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// A points ledger the model derives no invariant for: credited by an operation
/// with no inflow, and never settled in cash, so no conservation, solvency or
/// supply relation covers it.
contract PointsVault {
    mapping(address => uint256) public deposits;
    mapping(address => uint256) public points;

    function deposit() external payable {
        deposits[msg.sender] += msg.value;
    }

    function award(address who, uint256 amount) external {
        points[who] += amount;
    }

    function spend(uint256 amount) external {
        points[msg.sender] -= amount;
    }
}
