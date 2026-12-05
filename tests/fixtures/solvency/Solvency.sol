// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SolvencyToken {
    string public name = "Solvency";
    string public symbol = "SOL";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount);
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(allowance[from][msg.sender] >= amount);
        allowance[from][msg.sender] -= amount;
        require(balanceOf[from] >= amount);
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract VulnerableBank {
    SolvencyToken public token;
    mapping(address => uint256) public balanceOf;
    uint256 public totalAssets;

    constructor(SolvencyToken t) {
        token = t;
    }

    function deposit(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        balanceOf[msg.sender] += amount;
        totalAssets += amount;
    }

    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        // BUG: the balance is not decremented, so the same deposit pays twice.
        token.transfer(msg.sender, amount);
        totalAssets -= amount;
    }
}

contract SafeBank {
    SolvencyToken public token;
    mapping(address => uint256) public balanceOf;
    uint256 public totalAssets;

    constructor(SolvencyToken t) {
        token = t;
    }

    function deposit(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        balanceOf[msg.sender] += amount;
        totalAssets += amount;
    }

    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        balanceOf[msg.sender] -= amount;
        token.transfer(msg.sender, amount);
        totalAssets -= amount;
    }
}
