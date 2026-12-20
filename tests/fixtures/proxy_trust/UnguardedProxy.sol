pragma solidity ^0.8.19;

contract Logic {
    uint256 public value;
    function setValue(uint256 v) public { value = v; }
}

// The vulnerable twin: the implementation slot is a trust root, and any caller
// can write it. Whoever writes it chooses the code every later call runs -- and
// delegatecall executes that code against this contract's own storage.
contract UnguardedProxy {
    address public implementation;
    address public owner;

    constructor(address impl) { implementation = impl; owner = msg.sender; }

    function upgrade(address next) public { implementation = next; }

    function setValue(uint256 v) public {
        (bool ok, ) = implementation.delegatecall(
            abi.encodeCall(Logic.setValue, (v)));
        require(ok, "delegate failed");
    }
}
