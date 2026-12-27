pragma solidity ^0.8.0;

// A fair 1:1 vault: shares minted equal the assets deposited.
contract LinearVault {
    mapping(address => uint256) public shares;
    function deposit(uint256 amount) external {
        shares[msg.sender] += amount;
    }
}

// A tiered vault: it silently doubles the shares past a 10-unit threshold, so the
// map x -> shares is not homogeneous (f(2x) != 2 f(x) across the tier boundary).
contract TieredVault {
    mapping(address => uint256) public shares;
    function deposit(uint256 amount) external {
        if (amount >= 10) {
            shares[msg.sender] += amount * 2;
        } else {
            shares[msg.sender] += amount;
        }
    }
}

// A vault that issues no shares for a deposit below 100, i.e. a positive input
// yields a zero output: the zero-share issuance class.
contract ZeroShareVault {
    mapping(address => uint256) public shares;
    function deposit(uint256 amount) external {
        if (amount >= 100) {
            shares[msg.sender] += amount;
        }
    }
}
