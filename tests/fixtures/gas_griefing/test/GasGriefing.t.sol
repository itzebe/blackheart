// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {GasHog, GasVictim, GuardedGasVictim} from "../src/GasVictim.sol";

/// No forge-std: a test function that reverts is a failed test, which is all
/// this fixture needs.
contract GasGriefingTest {
    GasVictim victim;
    GuardedGasVictim guarded;
    GasHog hog;

    function setUp() public {
        victim = new GasVictim();
        guarded = new GuardedGasVictim();
        hog = new GasHog();
    }

    function _call(bytes memory data) internal returns (bool ok) {
        (ok, ) = address(victim).call{gas: 900_000}(data);
    }

    /// A cheap callback leaves the cleanup plenty of gas.
    function test_without_a_hog_the_cleanup_runs() public {
        require(_call(abi.encodeCall(GasVictim.run, (address(0)))), "call failed");
        require(victim.cleaned(), "cleanup did not run");
    }

    /// The 63/64 rule: a gas hog leaves the caller 1/64 and the cleanup fails.
    function test_the_63_64_rule_starves_the_cleanup() public {
        require(!_call(abi.encodeCall(GasVictim.run, (address(hog)))),
                "the call should have failed under a gas hog");
        require(!victim.cleaned(), "cleanup ran despite the griefing");
    }

    /// The control reserves gas and completes under the same griefing.
    function test_the_guard_reserves_gas_and_completes() public {
        (bool ok, ) = address(guarded).call{gas: 900_000}(
            abi.encodeCall(GuardedGasVictim.run, (address(hog)))
        );
        require(ok, "guarded call failed");
        require(guarded.cleaned(), "guarded cleanup did not run");
    }
}
