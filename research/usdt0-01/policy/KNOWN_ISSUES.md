# USDT0-01 — known-issues / prior-work exclusion register

Anything listed here is **known** and must not be submitted as a discovery.

## Audit inventory

Source: `https://github.com/Everdawn-Labs/usdt0-audit-reports` (public). Cloned 2026-11-20,
**103 PDF reports** across:

| Auditor | Files |
|---|---|
| Certora | 1 (IOTA coin FV) |
| ChainSecurity | 5 (USDT0 core, Arbitrum v2, Flare, HyperLiquid+Stable, Ink) |
| Guardian | ~55 (per-chain deployment + peer verification reviews) |
| OpenZeppelin | ~28 (core, child token, Stellar, TON, Hedera, OneSig, retainer series) |
| OtterSec | 4 (Stellar, TON, LZ native mesh, Tempo) |
| Paladin | 1 (Everdawn core, 10 Jan 2025) |
| TonTech | TON |
| Zellic | 4 (Ethena OFT, Stellar, TON, native-mesh 1.1) |

## Core OFT audits — severity summary

| Report | Crit | High | Med | Low | Notes |
|---|---|---|---|---|---|
| ChainSecurity `USDT0_audit.pdf` (14 Jan 2025) | 0 | 0 | 0 | 2 | Code corrected 1, risk accepted 1 |
| OpenZeppelin `USDT0_Audit.pdf` | 0 | 0 | 0 | 0 | Informational N-01…N-15 only |
| Paladin `20250110_Paladin_Everdawn_Final_Report.pdf` | 0 | 2 | 2 | — | Initial OFT design |

## Known issues that overlap this mission's hypotheses

| Ref | Issue | Overlaps | Status |
|---|---|---|---|
| **CS-USDT0-003** | `updateNameAndSymbol` does not affect `_domainSeparatorV4` — the separator is always computed from the original name/symbol given at init | H-03 | Auditor's fix was "removed functionality entirely". The **deployed** build instead overrides `_EIP712NameHash()` to read the live name, and the live separator **matches** the current name on Arbitrum and Optimism. Verified fixed. **Not reportable.** |
| **ChainSecurity Note 7.1** | "Arbitrarily large amount of USDT can be bridged" — recommends a RateLimiter; notes it limits usability | H-08 | Deliberate, documented, accepted. Requires a compromised privileged key. **Not an unprivileged attack; not reportable.** |
| **ChainSecurity 5.1** | Burning `TetherTokenOFTExtension` may ... (burn-path observation) | — | Resolved/corrected in the audited branch. |
| **ChainSecurity 6.1** | `TetherTokenOFTExtension` missing something in the burn path | — | Resolved. |
| **ChainSecurity 7.2** | USDT decimals do not match (shared-decimals note) | H-04 | Live check: all chains 6/6/rate-1. Consistent. **Not reportable.** |
| **OZ N-04** | Inconsistency on transfers to blocked recipients | — | Informational, by design. |
| **OZ N-13** | Inconsistency between `bridgeMint` and `bridgeBurn` | — | Informational. |

## Deployment-level reviews that already cover per-chain config

The Guardian series contains **per-chain deployment and peer-verification reports** for
Arbitrum, Optimism, Polygon, Corn, Flare, Conflux, Rootstock, Sei, Mantle, MegaETH, Monad,
Morph, XLayer, HyperEVM, Plasma, Tempo, Hedera, Stable, Stellar, Celo, Avalanche and more.
This means **peer wiring and per-chain configuration have already been independently reviewed**
for most of the mesh — the exact class of issue H-01/H-05 looked for. Any finding in that class
must therefore clear a high bar to be novel.

Notably **no Guardian report was found for the IOTA mesh on Ethereum** in the filename inventory,
which is consistent with H-01's conclusion that the IOTA adapter was never wired to peers.

## Repository facts

- No public USDT0 protocol source repo. `Everdawn-Labs` publishes only `usdt0-audit-reports`,
  `devtools`, `kodiak-static-public`, `hypercore-signing-request`.
- All review therefore performed against **verified deployed bytecode** on Blockscout/Etherscan.
