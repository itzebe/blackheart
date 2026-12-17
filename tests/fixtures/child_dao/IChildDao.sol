// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

interface IChildDao {
    function record(address who, uint256 amount) external;
}
