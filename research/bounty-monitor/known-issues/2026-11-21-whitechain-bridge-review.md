# Whitechain bridge — static review, no unprivileged path (2026-11-21)

**Verdict: no finding.** This records what was reviewed, what was verified, and the
four observations that are *not* exploitable by an unprivileged attacker, so the
same ground is not re-covered without new evidence.

- Source: `whitechain-labs/bridge-contracts`, commit `a9b7a82` (`release-3.0.0`,
  2025-12-16). Files read in full: `ether/contracts/main/modules/bridge/Bridge.sol`
  (660 lines), `.../mapper/Mapper.sol` (211), `.../libraries/ECDSAChecks.sol` (44).
- The Tron `Bridge.sol` is functionally identical: a whitespace-normalised diff is
  imports, pragma and declaration order only.

## Properties verified in code

1. The deposit authorisation hash is `keccak256(abi.encodePacked(sender, to,
   targetToken, gasAmount, amount, originChainId, targetChainId, deadline, salt))`
   — every field is fixed-width, so no packed-encoding ambiguity.
2. `usedHashes[hash]` is checked before use and set before any external call, and
   every fund-moving entry point is `nonReentrant`.
3. The signer must hold `RELAYER_ROLE`; `deadline` is enforced.
4. `Mapper.registerMapping` requires `block.chainid == originChainId` for a deposit
   map and `== targetChainId` for a withdraw map, and one index entry per
   (chain, token) key, so a mapping cannot be registered for the wrong chain.
5. Deposit maps require `withdrawType == None` and vice versa; coin deposits require
   `Lock`, coin withdrawals require `Unlock`.
6. Token deposits use a balance delta (`balanceAfter - balanceBefore`), so
   fee-on-transfer tokens are accounted correctly, and `Burn` burns `actualAmount`.
7. `_authorizeUpgrade` is `MULTISIG_ROLE`-only and the implementation constructor
   calls `_disableInitializers()`.

## Observations that are NOT findings

- `_executeTokenTransfer` / `_executeTokenTransferFrom` with `useTransfer == true`
  call `transfer`/`transferFrom` and ignore the boolean return. A token that
  returns `false` would not move funds while `receiveTokens` still emits
  `Withdrawal` and consumes the daily limit. Reaching this requires the MULTISIG to
  register such a token with `useTransfer = true`; it is a configuration footgun,
  not an attacker path.
- `receiveTokens` has no on-chain message replay guard: `externalId` is emitted but
  never stored. Replay prevention is the relayer's responsibility; the on-chain
  bound is the per-relayer daily limit. Design property, not a vulnerability.
- `enableMapping(0)` passes `mapCounter >= mapId` and would mark the all-zero record
  allowed. It is unreachable in practice because `receiveTokens` then fails the
  daily-limit check for token `bytes32(0)`, but the bound should exclude 0.
- `receiveTokens` does not re-check `block.chainid == targetChainId`; that is
  enforced at registration time in `Mapper`. A defence-in-depth gap only.

## What would justify reopening

A change to the signed preimage, to `usedHashes`, to the Mapper chain checks, or a
new unprivileged entry point in a later release. Monitor `bridge-contracts` commits
and the deployed Bridge implementation; neither was available as a verified
deployment at review time (the registry holds no Whitechain contract address).
