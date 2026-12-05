// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract GovernanceToken {
    string public name = "Governance";
    string public symbol = "GOV";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    mapping(address => mapping(address => uint256)) public allowance;

    struct Checkpoint {
        uint256 blockNumber;
        uint256 balance;
    }

    mapping(address => Checkpoint[]) private _checkpoints;

    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        _write(to, _balanceOf(to) + amount);
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _write(msg.sender, _balanceOf(msg.sender) - amount);
        _write(to, _balanceOf(to) + amount);
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function balanceOf(address account) public view returns (uint256) {
        return _balanceOf(account);
    }

    function balanceOfAt(address account, uint256 blockNumber) public view returns (uint256) {
        Checkpoint[] storage cps = _checkpoints[account];
        if (cps.length == 0) {
            return 0;
        }
        uint256 low = 0;
        uint256 high = cps.length - 1;
        while (low < high) {
            uint256 mid = (low + high + 1) / 2;
            if (cps[mid].blockNumber <= blockNumber) {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        if (cps[low].blockNumber > blockNumber) {
            return 0;
        }
        return cps[low].balance;
    }

    function _balanceOf(address account) internal view returns (uint256) {
        Checkpoint[] storage cps = _checkpoints[account];
        return cps.length == 0 ? 0 : cps[cps.length - 1].balance;
    }

    function _write(address account, uint256 balance) internal {
        Checkpoint[] storage cps = _checkpoints[account];
        if (cps.length > 0 && cps[cps.length - 1].blockNumber == block.number) {
            cps[cps.length - 1].balance = balance;
        } else {
            cps.push(Checkpoint(block.number, balance));
        }
    }
}

contract VulnerableGovernor {
    GovernanceToken public token;
    mapping(uint256 => uint256) public forVotes;
    mapping(uint256 => mapping(address => bool)) public voted;
    uint256 public proposalCount;

    constructor(GovernanceToken t) {
        token = t;
    }

    function propose() external returns (uint256) {
        return ++proposalCount;
    }

    function castVote(uint256 id, bool support) external {
        require(!voted[id][msg.sender]);
        voted[id][msg.sender] = true;
        if (support) {
            // BUG: current balance, not the balance at the proposal snapshot.
            forVotes[id] += token.balanceOf(msg.sender);
        }
    }
}

contract SafeGovernor {
    GovernanceToken public token;
    mapping(uint256 => uint256) public forVotes;
    mapping(uint256 => mapping(address => bool)) public voted;
    mapping(uint256 => uint256) public snapshotBlock;
    uint256 public proposalCount;

    constructor(GovernanceToken t) {
        token = t;
    }

    function propose() external returns (uint256) {
        uint256 id = ++proposalCount;
        snapshotBlock[id] = block.number;
        return id;
    }

    function castVote(uint256 id, bool support) external {
        require(!voted[id][msg.sender]);
        voted[id][msg.sender] = true;
        if (support) {
            forVotes[id] += token.balanceOfAt(msg.sender, snapshotBlock[id]);
        }
    }
}
