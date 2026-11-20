# USDT0-01 — hypothesis register

Status: `CLOSED-NO` (code/live state disproves it), `CLOSED-SAFE` (a guard exists and is verified),
`OPEN` (unresolved), `LEAD` (partial signal).

---

## H-01 — Two Ethereum adapters break the "only one per mesh" invariant

**Attacker claim.** LayerZero's `OFTAdapterUpgradeable` carries an explicit warning: *"ONLY 1 of
these should exist for a given global mesh."* The scope lists **two** Ethereum adapters, both
wrapping the same USDT (`0xdAC1…1EC7`), both owned by `0x4dff9b5b…0bf8`, both on endpoint
`0x1a4407…728c`. If they share a mesh, locked balances become ambiguous and one can be drained
against the other's accounting.

**Live evidence.**
- `Adapter-ETH` `0x6c96de32…1dee` — impl `0xcd979b10…79a4`, **3,682,368,748.678192 USDT** locked,
  19 peers.
- `Adapter-IOTA` `0xAEf027F9…3414` — impl `0x1ab288f4…1d99`, **965,864.678092 USDT** locked,
  **0 peers**.

Peer enumeration across 28 candidate EIDs returned 19 peers on Adapter-ETH (Arbitrum, Optimism,
Polygon, Sei, Mantle, Ink, Unichain, Flare, Conflux, Rootstock, Stable, Monad, MegaETH, Morph,
XLayer, Berachain, Hedera, Tempo, HyperEVM) and **zero** on Adapter-IOTA.

**Outcome.** `CLOSED-NO`. The two adapters are **separate meshes** — Adapter-IOTA has no peers
configured at all, so it cannot send or receive. There is no shared accounting to confuse, and
its 965,864 USDT is simply stranded, not at risk.

---

## H-02 — Stale IOTA adapter implementation is missing a fix present in the main adapter

**Attacker claim.** The two adapters run different implementations (11,390 vs 11,666 runtime
bytes). The smaller one may predate a security fix.

**Code.** Extracted both verified source trees and diffed them. The only differences are in
OpenZeppelin library files — `SafeERC20.sol` differs, and `Address.sol` / `Errors.sol` exist only
in the newer tree. The `OAdapterUpgradeable` source itself and all LayerZero `OFT*`/`OApp*` files
are byte-identical.

**Outcome.** `CLOSED-NO`. OZ library version drift, not a behavioural difference in protocol
code. The size delta is explained by library inlining.

---

## H-03 — `updateNameAndSymbol` desynchronises the EIP-712 domain separator

**Attacker claim.** `TetherTokenOFTExtension` overrides `_EIP712NameHash()` to return
`keccak256(bytes(name()))` from **mutable** storage, and exposes `updateNameAndSymbol()` to the
owner. ChainSecurity flagged exactly this (CS-USDT0-003, "Updated Name and Symbol Do Not Affect
Domain Separator"). If the domain separator goes stale, previously issued permits/EIP-3009
authorizations could be replayed or invalidated in a way that traps or steals balances.

**Code + live state.** Recomputed the EIP-712 domain separator from the *current* on-chain name
and compared against `DOMAIN_SEPARATOR()`:

| Chain | name | chainId | match |
|---|---|---|---|
| Arbitrum | `USD₮0` | 42161 | **true** |
| Optimism | `USD₮0` | 10 | **true** |

**Outcome.** `CLOSED-SAFE`. The separator tracks the live name, i.e. the `_EIP712NameHash()`
override is present and working as intended — the ChainSecurity fix ("removed functionality
entirely" in the audited branch) has been superseded by a correct override in the deployed build.
The owner-only setter is also not an unprivileged surface.

---

## H-04 — Decimal mismatch across the mesh mints more than was locked

**Attacker claim.** If a destination OFT has a different `sharedDecimals` or conversion rate, a
send can be credited more than it debited, inflating supply against a fixed lock.

**Live evidence.** Every reachable chain reports `decimals = 6`, `sharedDecimals = 6`,
`decimalConversionRate = 1`:

| Chain | token decimals | sharedDecimals | convRate |
|---|---|---|---|
| Arbitrum | 6 | 6 | 1 |
| Optimism | 6 | 6 | 1 |
| Unichain | 6 | 6 | 1 |

**Outcome.** `CLOSED-SAFE`. Uniform 6-decimal mesh, conversion rate 1 — no rounding surface.

---

## H-05 — `oftContract` misconfigured, letting a non-OFT caller mint

**Attacker claim.** `crosschainMint` / `crosschainBurn` are gated by `onlyAuthorizedSender`
(`msg.sender == oftContract`). If `oftContract` points at an attacker-controlled or wrong
address, anyone can mint unbacked USDT0.

**Live evidence.** `oftContract()` vs the configured LayerZero peer, per chain:

| Chain | oftContract | peer | match |
|---|---|---|---|
| Unichain | `0xc07be899…3ec3` | `0xc07bE899…3EC3` | true |
| Arbitrum | `0x14e4a1b1…8d92` | `0x14E4A1B1…8D92` | true |
| Optimism | `0xf03b4d9a…a0ad` | `0xF03b4d9A…A0aD` | true |
| Mantle | `0xcb768e26…59cc` | `0xcb768e26…59CC` | true |
| Berachain | `0x3dc96399…79cb` | `0x3Dc96399…79cB` | true |
| Sei | `0x56fe74a2…cc60` | `0x56Fe74A2…CC60` | true |

**Outcome.** `CLOSED-SAFE`. `oftContract` equals the peer on every reachable chain. The mint
authority is exactly the bridge.

---

## H-06 — EIP-3009 authorization replay / wrong-binding

**Attacker claim.** Replay a `TransferWithAuthorization`, or redirect one to a different
recipient/amount.

**Code.** `EIP3009.sol` is Circle's reference implementation (Apache-2.0), adapted by Tether.
`_transferWithAuthorizationValidityCheck` hashes `(typehash, from, to, value, validAfter,
validBefore, nonce)` and binds it to `domainSeparator()`; `_markAuthorizationAsUsed` sets the
per-authorizer nonce before any transfer. `_receiveWithAuthorization` additionally requires
`to == msg.sender` to block front-running.

**Outcome.** `CLOSED-SAFE`. Every field that matters is bound; nonce is single-use.

---

## H-07 — `TetherTokenOFTExtension` reuses storage / breaks upgrade layout

**Attacker claim.** The extension declares `address public oftContract`, two strings, and
`uint256[47] private __gap` after inheriting `TetherTokenV2`. If the gap or ordering is wrong, an
upgrade corrupts balances.

**Code.** Verified the declared layout matches the deployed storage: `oftContract()` returns the
correct peer on six chains, `name()`/`symbol()` return the updated values, `DOMAIN_SEPARATOR()` is
consistent, and `totalSupply()`/`balanceOf` are coherent (Arbitrum supply 898,949,954.736041).
The `__gap` of 47 is sized to preserve the slot budget.

**Outcome.** `CLOSED-SAFE` on all observable evidence. Not provable without the upgrade history,
which is not public — recorded as a limitation rather than a finding.

---

## H-08 — Rate-limit absence enables mesh-wide drain

**Attacker claim.** ChainSecurity Note 7.1 records that an *"arbitrarily large amount of USDT can
be bridged"* and recommends a RateLimiter. If the owner key or an OFT path is compromised, the
whole 3.68B lock can move at once.

**Outcome.** `CLOSED-NO` for this attacker. This requires a compromised privileged key — it is
not reachable by an unprivileged actor, and it is a **known, documented, accepted** design
decision (ChainSecurity Note 7.1, "raise awareness"). Reporting it would be reporting a known
issue.

---

## Open leads carried forward

- **`Adapter-IOTA` holds 965,864.678092 USDT with zero peers** — funds are stranded by
  configuration, not stolen. If IOTA bridging is ever wired up, this adapter needs a fresh review
  because its peer mesh has never been exercised.
- **No public source repo** for USDT0 (`Everdawn-Labs` publishes only audit reports and devtools).
  All review was done against verified deployed bytecode, which is the stronger evidence anyway,
  but the upgrade history could not be audited.
