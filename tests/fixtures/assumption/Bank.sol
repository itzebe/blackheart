pragma solidity ^0.8.0;

interface IGuestToken {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

// Credits the requested amount, ignoring what the token actually delivered.
contract NaiveBank {
    IGuestToken public token;
    mapping(address => uint256) public balanceOf;

    constructor(IGuestToken _token) { token = _token; }

    function deposit(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        balanceOf[msg.sender] += amount;
    }

    function withdraw(uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        token.transfer(msg.sender, amount);
    }
}

// Credits only what the token balance actually grew by -- fee-aware.
contract CheckedBank {
    IGuestToken public token;
    mapping(address => uint256) public balanceOf;

    constructor(IGuestToken _token) { token = _token; }

    function deposit(uint256 amount) external {
        uint256 before = token.balanceOf(address(this));
        token.transferFrom(msg.sender, address(this), amount);
        balanceOf[msg.sender] += token.balanceOf(address(this)) - before;
    }

    function withdraw(uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        token.transfer(msg.sender, amount);
    }
}
