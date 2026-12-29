// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// OZ 5's shape: the allowance is spent by an internal helper, not by the
/// operation's own statement. A rule that read only the operation's effects
/// would call every OZ token an unconsumed allowance.
contract OZ5Token {
    mapping(address => uint256) internal _balances;
    mapping(address => mapping(address => uint256)) internal _allowances;
    uint256 internal _totalSupply;

    function mint(address to, uint256 amount) external {
        _balances[to] += amount;
        _totalSupply += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        _allowances[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _balances[msg.sender] -= amount;
        _balances[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        _spendAllowance(from, msg.sender, amount);
        _balances[from] -= amount;
        _balances[to] += amount;
        return true;
    }

    function _spendAllowance(address owner, address spender, uint256 amount) internal {
        uint256 current = _allowances[owner][spender];
        require(current >= amount, "insufficient allowance");
        _allowances[owner][spender] = current - amount;
    }
}
