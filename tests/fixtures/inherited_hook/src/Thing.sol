// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Hook} from "../dependencies/oz/src/Hook.sol";

contract Thing is Hook {
    uint256 public total;
    bool private _initializing;

    function initializing() internal view override returns (bool) {
        return _initializing;
    }

    function boot() external {
        __Hook_init();
        total = 1;
    }
}
