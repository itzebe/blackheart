pragma solidity ^0.8.19;

contract Logic {
    uint256 public value;
    function setValue(uint256 v) public { value = v; }
}

// The guarded twin: one method different -- the write to the trust root is
// gated on the owner.
contract GuardedProxy {
    address public implementation;
    address public owner;

    constructor(address impl) { implementation = impl; owner = msg.sender; }

    function upgrade(address next) public {
        require(msg.sender == owner, "not owner");
        implementation = next;
    }

    function setValue(uint256 v) public {
        (bool ok, ) = implementation.delegatecall(
            abi.encodeCall(Logic.setValue, (v)));
        require(ok, "delegate failed");
    }
}
