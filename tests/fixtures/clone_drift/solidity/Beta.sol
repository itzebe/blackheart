pragma solidity ^0.8.20;

contract BetaVault {
    mapping(address => uint256) public balances;

    function withdraw(uint256 amount) external {
        require(amount > 0, "zero");
        balances[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }
}
