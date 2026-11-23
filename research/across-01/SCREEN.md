# ACROSS-01 — no payable bug

Across core (SpokePool/HubPool) is continuously OpenZeppelin-audited. The newest component,
contracts/sp1-helios/SP1Helios.sol, is permissioned: update() is onlyRole(STATE_UPDATER_ROLE),
so a verification bug there is a trusted-updater issue, not an unprivileged attack. No unprivileged
surface with a plausible new bug. Dropped.
