// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Reads cleanly and derives nothing: a score ledger with no supply, no claim,
/// no authority slot and no two-way index. The funnel's "blocked" fixture, so
/// the derivation gap has a control that cannot be closed by a new family.
contract ScoreBook {
    mapping(address => uint256) public scores;
    uint256 public total;

    event Scored(address indexed who, uint256 score);

    function setScore(uint256 score) external {
        scores[msg.sender] = score;
        total += score;
        emit Scored(msg.sender, score);
    }
}
