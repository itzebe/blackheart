// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TAG_VAULT, WAD} from "./utils/Constants.sol";

interface IRegistry {
    function getContractAddressForName(string calldata name) external view returns (address);
}

contract Vault {
    IRegistry public registry;
    uint256 public total;
    mapping(address => uint256) public balances;

    modifier onlyTagged() {
        address tagged = registry.getContractAddressForName(TAG_VAULT);
        if (tagged != msg.sender) {
            revert("not tagged");
        }
        _;
    }

    function deposit(uint256 amount) external {
        balances[msg.sender] += amount;
        total += amount;
    }

    function withdraw(uint256 amount) external onlyTagged {
        balances[msg.sender] -= amount;
        total -= amount;
    }

    function scaled() external pure returns (uint256) {
        return WAD;
    }
}
