// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Two shapes `role-authorization` must tell apart.
///   * `enabled` is keyed on each caller's own account (`enabled[msg.sender][module]`): a
///     vault enabling a module on itself. Every writer is caller-scoped, so the table is a
///     per-caller config, NOT a shared authority -- no invariant is derived for it.
///   * `mixed` has a global writer (`grantRole` writes any role id) as well as a callers'
///     own rows, so a caller can grow a *shared* membership set: it stays a role table.
contract PerCallerConfig {
    mapping(address => mapping(address => bool)) public enabled;
    mapping(bytes32 => mapping(address => bool)) public mixed;

    function setEnabled(address module, bool on) external {
        enabled[msg.sender][module] = on;
    }

    function runModule(address module) external {
        require(enabled[msg.sender][module], "module");
    }

    function grantRole(bytes32 role, address account) external {
        mixed[role][account] = true;
    }

    function useRole(bytes32 role) external {
        require(mixed[role][msg.sender], "role");
    }
}
