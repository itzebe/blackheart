// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

abstract contract Hook {
    modifier onlyInitializing() {
        require(initializing(), "not initializing");
        _;
    }

    function initializing() internal view virtual returns (bool);

    // The OZ upgradeable-initialiser shape: a body that does nothing at all.
    function __Hook_init() internal onlyInitializing {
    }

    function extra() internal pure returns (uint256) {
        return 1;
    }

    // Not a no-op: the body writes, and the model must refuse rather than assume.
    function __HookWithBody_init() internal onlyInitializing {
        hookWrites += 1;
    }

    uint256 internal hookWrites;
}
