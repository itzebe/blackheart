// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

contract Asset is ERC20 {
    constructor() ERC20("Asset", "AST") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function balanceOf(address account) public view override returns (uint256) {
        return super.balanceOf(account);
    }

    function approve(address spender, uint256 amount) public override returns (bool) {
        return super.approve(spender, amount);
    }

    function transfer(address to, uint256 amount) public override returns (bool) {
        return super.transfer(to, amount);
    }
}

contract VulnerableUpgradeableVault {
    Asset public asset;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    bool private initialized;

    function initialize(Asset a, address) external {
        require(!initialized);
        initialized = true;
        asset = a;
    }

    function deposit(uint256 assets) external returns (uint256) {
        asset.transferFrom(msg.sender, address(this), assets);
        balanceOf[msg.sender] += assets;
        totalSupply += assets;
        return assets;
    }

    function withdraw(uint256 shares) external returns (uint256) {
        require(balanceOf[msg.sender] >= shares);
        // BUG: the balance is not decremented, so the same shares pay twice.
        asset.transfer(msg.sender, shares);
        return shares;
    }
}
