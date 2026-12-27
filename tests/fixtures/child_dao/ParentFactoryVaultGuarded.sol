// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./ChildDao.sol";

interface IDaoCreator {
    function createDao(address curator) external returns (address);
}

/// The guarded twin: the balance is zeroed before the payout, so the child
/// call and the re-entry it precedes cannot pay twice.
contract ParentFactoryVaultGuarded {
    mapping(address => uint256) public balanceOf;
    IDaoCreator public creator;
    ChildDao public newChild;

    constructor(address _creator) {
        creator = IDaoCreator(_creator);
    }

    function createChild(address curator) internal returns (ChildDao) {
        return ChildDao(creator.createDao(curator));
    }

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balanceOf[msg.sender];
        require(amount > 0, "nothing to withdraw");
        balanceOf[msg.sender] = 0;
        newChild = createChild(msg.sender);
        newChild.record(msg.sender, amount);
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
    }

    receive() external payable {}
}
