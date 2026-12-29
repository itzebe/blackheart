// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Three statements of one construct the model refuses (an assembly block that
/// writes a literal slot, which cannot be attributed to a declared variable), so
/// the model's own backlog has a class to mine. A fixture for `brain invent`,
/// not a target.
contract Heavy {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    uint256 public cursor;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        totalSupply += msg.value;
    }

    function rawOne(uint256 x) external {
        assembly {
            sstore(0, x)
        }
    }

    function rawTwo(uint256 x) external {
        assembly {
            sstore(1, x)
        }
    }

    function rawThree(uint256 x) external {
        assembly {
            sstore(2, x)
        }
    }
}
