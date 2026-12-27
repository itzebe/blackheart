pragma solidity ^0.8.19;

// The guarded twin: claim zeroes the balance before it pays, so a second claim
// pays nothing. The same five-step lifecycle runs; the invariant holds.
contract GuardedGated {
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
        uint256 amount = balances[msg.sender];
        balances[msg.sender] = 0;
        total -= amount;
        payable(msg.sender).transfer(amount);
    }
}
