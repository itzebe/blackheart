// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// The same name, a smaller copy, and it sorts first: the plain OZ contract that
// has no initialiser. A registry that lets file order decide picks this one and
// loses the inherited `__Hook_init()` the derived contract calls.
abstract contract Hook {
    function initializing() internal view virtual returns (bool);
}
