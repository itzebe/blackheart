// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {TestToken, VaultVulnerable, VaultFixed, VaultBase} from "../src/Vault.sol";

/// @dev Adversarial actor driving arbitrary deposit/donate/withdraw sequences while
///      tracking, per actor, total deposited and total withdrawn.
contract VaultHandler is Test {
    TestToken public token;
    VaultBase public vault;
    address[] public actors;
    mapping(address => uint256) public deposited;
    mapping(address => uint256) public withdrawn;

    constructor(TestToken _token, VaultBase _vault) {
        token = _token;
        vault = _vault;
        actors.push(address(0xA11CE));
        actors.push(address(0xB0B));
        actors.push(address(0xC0C));
        for (uint256 i = 0; i < actors.length; i++) {
            token.mint(actors[i], 1e30);
            vm.prank(actors[i]);
            token.approve(address(vault), type(uint256).max);
        }
    }

    function actorCount() external view returns (uint256) {
        return actors.length;
    }

    function _actor(uint256 seed) internal view returns (address) {
        return actors[seed % actors.length];
    }

    function deposit(uint256 actorSeed, uint256 amount) external {
        address a = _actor(actorSeed);
        amount = bound(amount, 1, 1e24);
        vm.prank(a);
        vault.deposit(amount);
        deposited[a] += amount;
    }

    function donate(uint256 actorSeed, uint256 amount) external {
        address a = _actor(actorSeed);
        amount = bound(amount, 1, 1e24);
        vm.prank(a);
        vault.donate(amount);
    }

    function withdraw(uint256 actorSeed, uint256 shareAmount) external {
        address a = _actor(actorSeed);
        uint256 held = vault.shares(a);
        if (held == 0) return;
        shareAmount = bound(shareAmount, 1, held);
        vm.prank(a);
        uint256 returned = vault.withdraw(shareAmount);
        withdrawn[a] += returned;
    }
}

/// @title Stateful invariant tests for the real security property.
/// @notice Property: for every actor, the assets they can still redeem plus the assets
///         they already withdrew must be at least what they deposited. A donation
///         legitimately *raises* this, so it is a lower bound. The vulnerable vault
///         breaks it (a depositor is rounded to zero shares); the fixed vault does not.
contract VaultFixedInvariant is Test {
    VaultHandler internal handler;
    VaultFixed internal vault;
    TestToken internal token;

    function setUp() public {
        token = new TestToken();
        vault = new VaultFixed(token);
        handler = new VaultHandler(token, vault);
        targetContract(address(handler));
    }

    function invariant_principal_preserved() public view {
        uint256 n = handler.actorCount();
        for (uint256 i = 0; i < n; i++) {
            address a = handler.actors(i);
            uint256 depositTotal = handler.deposited(a);
            if (depositTotal == 0) continue;
            uint256 redeemable = vault.convertToAssets(vault.shares(a));
            assertGe(
                redeemable + handler.withdrawn(a),
                depositTotal,
                "actor cannot recover what they deposited"
            );
        }
    }
}

contract VaultVulnerableInvariant is Test {
    VaultHandler internal handler;
    VaultVulnerable internal vault;
    TestToken internal token;

    function setUp() public {
        token = new TestToken();
        vault = new VaultVulnerable(token);
        handler = new VaultHandler(token, vault);
        targetContract(address(handler));
    }

    /// @notice DEMONSTRATION: this invariant is broken by the vulnerable vault.
    ///         Run `forge test --match-contract VaultVulnerableInvariant` to see the
    ///         counterexample sequence. It is expected to FAIL; that failure is the
    ///         evidence, and Foundry prints the exact call sequence to reproduce it.
    function invariant_principal_preserved() public view {
        uint256 n = handler.actorCount();
        for (uint256 i = 0; i < n; i++) {
            address a = handler.actors(i);
            uint256 depositTotal = handler.deposited(a);
            if (depositTotal == 0) continue;
            uint256 redeemable = vault.convertToAssets(vault.shares(a));
            assertGe(
                redeemable + handler.withdrawn(a),
                depositTotal,
                "actor cannot recover what they deposited"
            );
        }
    }
}
