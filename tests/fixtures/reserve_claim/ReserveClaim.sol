// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ReserveToken {
    string public name = "Reserve";
    string public symbol = "RSV";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount);
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(allowance[from][msg.sender] >= amount);
        allowance[from][msg.sender] -= amount;
        require(balanceOf[from] >= amount);
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// The property is the contract's own statement: the assets it records as
/// deposited are covered by the token balance it holds. The slot is not called a
/// "reserve", so no name rule pairs it with the token -- the predicate does.
contract VulnerableClaimVault {
    ReserveToken public token;
    mapping(address => uint256) public deposits;
    uint256 public totalAssetsDepositedOrReserved;

    constructor(ReserveToken t) {
        token = t;
    }

    function _isNotExternallyLiquidated() internal view returns (bool) {
        return totalAssetsDepositedOrReserved <= token.balanceOf(address(this));
    }

    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount));
        deposits[msg.sender] += amount;
        totalAssetsDepositedOrReserved += amount;
    }

    /// Pays the claim and leaves the recorded total untouched.
    function withdraw(uint256 amount) external {
        require(_isNotExternallyLiquidated());
        require(deposits[msg.sender] >= amount);
        deposits[msg.sender] -= amount;
        require(token.transfer(msg.sender, amount));
    }
}

contract SafeClaimVault {
    ReserveToken public token;
    mapping(address => uint256) public deposits;
    uint256 public totalAssetsDepositedOrReserved;

    constructor(ReserveToken t) {
        token = t;
    }

    function _isNotExternallyLiquidated() internal view returns (bool) {
        return totalAssetsDepositedOrReserved <= token.balanceOf(address(this));
    }

    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount));
        deposits[msg.sender] += amount;
        totalAssetsDepositedOrReserved += amount;
    }

    function withdraw(uint256 amount) external {
        require(_isNotExternallyLiquidated());
        require(deposits[msg.sender] >= amount);
        deposits[msg.sender] -= amount;
        totalAssetsDepositedOrReserved -= amount;
        require(token.transfer(msg.sender, amount));
    }
}

/// The Twyne shape: the reserve, the predicate and the payout live in a base,
/// and the concrete contract is the one the composition links to the token.
abstract contract InheritedVaultBase {
    ReserveToken public token;
    mapping(address => uint256) public deposits;
    uint256 public totalAssetsDepositedOrReserved;

    function _isNotExternallyLiquidated() internal view returns (bool) {
        return totalAssetsDepositedOrReserved <= token.balanceOf(address(this));
    }

    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount));
        deposits[msg.sender] += amount;
        totalAssetsDepositedOrReserved += amount;
    }

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount);
        deposits[msg.sender] -= amount;
        require(token.transfer(msg.sender, amount));
    }
}

contract InheritedClaimVault is InheritedVaultBase {
    constructor(ReserveToken t) {
        token = t;
    }
}

/// A predicate that reads no balance states no covering claim: the rule must not
/// derive one from the slot's name or from the helper's existence.
contract UnclaimedVault {
    ReserveToken public token;
    mapping(address => uint256) public deposits;
    uint256 public totalAssetsDepositedOrReserved;

    constructor(ReserveToken t) {
        token = t;
    }

    function _withinDeviation() internal view returns (bool) {
        return totalAssetsDepositedOrReserved <= 100;
    }

    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount));
        deposits[msg.sender] += amount;
        totalAssetsDepositedOrReserved += amount;
    }
}

/// The predicate guards a function the derived contract declares itself: the
/// base's body is gone from the merged surface, so the lookup must follow bases.
contract DerivedGuardedVault is InheritedVaultBase {
    constructor(ReserveToken t) {
        token = t;
    }

    function withdrawAll() external {
        require(_isNotExternallyLiquidated());
        uint256 amount = deposits[msg.sender];
        deposits[msg.sender] = 0;
        require(token.transfer(msg.sender, amount));
    }
}

/// A mid-body ``require`` on the predicate is a step condition, not a guard.
contract MidBodyClaimVault {
    ReserveToken public token;
    mapping(address => uint256) public deposits;
    uint256 public totalAssetsDepositedOrReserved;

    constructor(ReserveToken t) {
        token = t;
    }

    function _isNotExternallyLiquidated() internal view returns (bool) {
        return totalAssetsDepositedOrReserved <= token.balanceOf(address(this));
    }

    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount));
        deposits[msg.sender] += amount;
        totalAssetsDepositedOrReserved += amount;
    }

    function skim(uint256 amount) external {
        deposits[msg.sender] -= amount;
        require(_isNotExternallyLiquidated());
        require(token.transfer(msg.sender, amount));
    }
}
