// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// A minimal fixture for the Solidity AST front-end. It deliberately contains the
/// shapes the extractor must classify: an ownership guard, a paused guard, a
/// payable entry point, a public unguarded state transition, an external call to
/// a dependency, and a balance mapping.
interface IOracle {
    function price() external view returns (uint256);
}

contract Owned {
    address public owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function nominateNewOwner(address newOwner) external onlyOwner {
        owner = newOwner;
    }
}

contract Vault is Owned {
    mapping(address => uint256) public balances;
    IOracle public oracle;
    bool public paused;
    uint256 public totalDeposits;

    modifier notPaused() {
        require(!paused, "paused");
        _;
    }

    function deposit() external payable notPaused {
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }

    function withdraw(uint256 amount) external notPaused {
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
        totalDeposits -= amount;
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
    }

    function poke() external {
        uint256 p = oracle.price();
        totalDeposits = totalDeposits + p - p;
    }

    function setOracle(address o) external onlyOwner {
        oracle = IOracle(o);
    }
}
