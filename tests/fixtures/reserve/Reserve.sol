// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ReserveToken {
    string public name = "Reserve";
    string public symbol = "RSV";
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

contract VulnerableReserve {
    ReserveToken public token;
    uint256 public reserve;

    function add(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        reserve += amount;
    }

    // BUG: the tokens leave but the reserve it records does not fall, so the
    // contract now claims backing it no longer holds.
    function sweep(address to, uint256 amount) external {
        token.transfer(to, amount);
    }
}

contract SafeReserve {
    ReserveToken public token;
    uint256 public reserve;

    function add(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        reserve += amount;
    }

    function sweep(address to, uint256 amount) external {
        require(amount <= reserve);
        reserve -= amount;
        token.transfer(to, amount);
    }
}

contract AmbiguousPool {
    ReserveToken public token0;
    ReserveToken public token1;
    uint256 public reserve0;
    uint256 public reserve1;

    function add(uint256 amount) external {
        token0.transferFrom(msg.sender, address(this), amount);
        reserve0 += amount;
    }

    function sweep(address to, uint256 amount) external {
        token0.transfer(to, amount);
    }
}
