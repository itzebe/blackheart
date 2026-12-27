pragma solidity ^0.4.11;

contract LegacyGuard {
    mapping(address => uint) public balances;
    mapping(uint => bytes32) public stored;

    function propose(uint id, address to, uint amount) {
        stored[id] = sha3(to, amount);
    }

    // The hash comparison lives in the guard, where the legacy spelling is an
    // expression, not a statement.
    function execute(uint id, address to, uint amount) {
        if (stored[id] != sha3(to, amount)) throw;
        balances[to] += amount;
    }
}
