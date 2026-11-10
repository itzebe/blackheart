// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {TestToken, VaultVulnerable} from "./Vault.sol";

/// @dev A separate victim account so its vault position is distinct from the
///      fuzzer's (which plays the attacker).
contract Victim {
    TestToken public token;
    VaultVulnerable public vault;
    uint256 public deposited;

    constructor(TestToken _token, VaultVulnerable _vault) {
        token = _token;
        vault = _vault;
    }

    function fund(uint256 amount) public {
        token.mint(address(this), amount);
        token.approve(address(vault), amount);
    }

    function deposit(uint256 amount) external {
        fund(amount);
        vault.deposit(amount);
        deposited += amount;
    }

    function redeemable() external view returns (uint256) {
        return vault.convertToAssets(vault.shares(address(this)));
    }
}

/// @title Echidna property harness for the vulnerable vault.
/// @notice `echidna_*` functions return `true` when the property holds; Echidna
///         searches for a call sequence that makes one return `false`. The fuzzer's
///         own account plays the attacker (seed + donate), `Victim` is the target.
contract VaultEchidna {
    TestToken public token;
    VaultVulnerable public vault;
    Victim public victim;

    constructor() {
        token = new TestToken();
        vault = new VaultVulnerable(token);
        victim = new Victim(token, vault);
        token.mint(address(this), 1e30);
        token.approve(address(vault), type(uint256).max);
    }

    /// @notice Attacker seeds a position and donates to inflate the share price.
    function attackerSeed(uint256 amount) public {
        amount = amount % 1e24 + 1;
        token.mint(address(this), amount);
        vault.deposit(amount);
    }

    function attackerDonate(uint256 amount) public {
        amount = amount % 1e24 + 1;
        token.mint(address(this), amount);
        vault.donate(amount);
    }

    /// @notice Victim deposits into the (possibly inflated) vault.
    function victimDeposit(uint256 amount) public {
        amount = amount % 1e24 + 1;
        victim.deposit(amount);
    }

    /// @notice PROPERTY: a deposit of at least 1 unit must remain redeemable for > 0.
    function echidna_no_deposit_becomes_worthless() public view returns (bool) {
        if (victim.deposited() == 0) return true;
        return victim.redeemable() > 0;
    }
}
