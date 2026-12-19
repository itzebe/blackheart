pragma solidity ^0.8.19;

// The lifecycle shape a forward search cannot reach inside a depth-4 budget:
// five steps, each gated by a value the previous one writes. deposit funds the
// caller; openRound needs a balance; vote needs an open round; finalize needs a
// vote; claim needs a finalized round and a passed deadline, and pays the
// balance without zeroing it, so a second claim pays twice.
contract VulnerableGated {
    mapping(address => uint256) public balances;
    uint256 public total;
    mapping(address => bool) public voted;

    struct Round {
        uint256 deadline;
        bool open;
        bool finalized;
    }
    Round[] public rounds;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        total += msg.value;
    }

    function openRound(uint256 period) external {
        require(balances[msg.sender] > 0, "no stake");
        rounds.push(Round(block.timestamp + period, true, false));
    }

    function vote(uint256 id) external {
        require(id < rounds.length, "no round");
        require(block.timestamp < rounds[id].deadline, "closed");
        require(!voted[msg.sender], "voted");
        voted[msg.sender] = true;
    }

    function finalize(uint256 id) external {
        require(id < rounds.length, "no round");
        require(voted[msg.sender], "no vote");
        rounds[id].finalized = true;
    }

    function claim(uint256 id) external {
        require(id < rounds.length, "no round");
        require(block.timestamp >= rounds[id].deadline, "open");
        require(voted[msg.sender], "no vote");
        require(rounds[id].finalized, "not final");
        payable(msg.sender).transfer(balances[msg.sender]);
    }
}
