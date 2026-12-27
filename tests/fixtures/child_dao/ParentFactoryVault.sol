// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./ChildDao.sol";

/// A factory the tree does not contain: the DAO's ``DAO_Creator``, which
/// deploys the child and returns its address.
interface IDaoCreator {
    function createDao(address curator) external returns (address);
}

/// The DAO's shape with the child *deployed by a factory*: the address comes
/// from a contract outside the tree, so the model cannot compute it, and the
/// declared type of the return is what says which code a call on it runs.
contract ParentFactoryVault {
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
        newChild = createChild(msg.sender);
        newChild.record(msg.sender, amount);
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balanceOf[msg.sender] = 0;
    }

    receive() external payable {}
}
