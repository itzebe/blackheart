// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./IChildDao.sol";

/// The child contract the parent calls before it pays a splitter.
contract ChildDao is IChildDao {
    mapping(address => uint256) public recorded;
    uint256 public totalRecorded;

    function record(address who, uint256 amount) external override {
        recorded[who] += amount;
        totalRecorded += amount;
    }
}
