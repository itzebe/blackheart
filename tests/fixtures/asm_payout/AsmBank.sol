// The payout is written in assembly: `call(gas(), caller(), amount, ...)` moves
// the ether with no `transfer`/`call{value:}` the statement parser used to see,
// so the whole operation was unmodelled. The vulnerable twin pays without
// debiting the claim -- one deposit can be claimed until the contract is empty --
// and the guarded twin debits first.
contract AsmBank {
    mapping(address => uint256) public balanceOf;

    function deposit(uint256 amount) external payable {
        require(msg.value == amount);
        balanceOf[msg.sender] += amount;
    }

    function claim(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        assembly { let ok := call(gas(), caller(), amount, 0, 0, 0, 0) }
    }
}

contract SafeAsmBank {
    mapping(address => uint256) public balanceOf;

    function deposit(uint256 amount) external payable {
        require(msg.value == amount);
        balanceOf[msg.sender] += amount;
    }

    function claim(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        balanceOf[msg.sender] -= amount;
        assembly { let ok := call(gas(), caller(), amount, 0, 0, 0, 0) }
    }
}
