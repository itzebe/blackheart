# MERKL-01-F04 — Three divergent DistributionCreator builds are live; Polygon runs a contract absent from the audited repository

**Status:** VALID observation — **NOT BOUNTY-ELIGIBLE** (no security impact demonstrated)
**Severity claim:** none. Informational / supply-chain transparency.
**Component:** `DistributionCreator` implementation across all 7 supported chains
**Discovered:** 2026-11-19

---

## 1. Summary

Merkl's `DistributionCreator` proxy (`0x8BB4C975Ff3c250e0ceEA271728547f3802B36Fd`) is deployed
at the **same address on every chain**, but the implementation behind it is **not the same
contract** everywhere. Three distinct runtime builds are live:

| build | chains | runtime size | provenance |
|---|---|---|---|
| A | Ethereum, Base | 19,342 B | commit `6055e6b` "chore: upgrade distrib creator (#152)", 2026-03-16 |
| B | Arbitrum, Optimism, Gnosis, Avalanche | 19,002 B | commit `01c99d0` "chore: audit review (#146)", 2026-01-26 |
| C | Polygon | 21,270 B | **`DistributionCreatorWithDistributions` — not present in the public repo** |

Every build is **post-audit**: all three contain `recover`, `getLatestCampaignParams` and
`reallocateCampaignRewards`, and none contains the audited-era `recoverFees(address[],address)`.
So the audited `2025-11-merkl` snapshot is not what runs anywhere.

## 2. How it was established

1. Read the EIP-1967 implementation slot
   (`0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc`) for the proxy on each
   of the 7 chains.
2. Fetched the runtime bytecode of each implementation and measured it.
3. Compiled the public repository at candidate commits with the project's own settings
   (solc 0.8.25, optimizer on, 100 runs) and matched bytecode length:
   `6055e6b` → 19,342 B, `01c99d0` → 19,002 B.
4. Decoded the trailing CBOR metadata of every deployed build: all are
   `solc 0.8.25+commit.b61c2a91`, but each carries a **different IPFS source hash**
   (`…22956cd3…`, `…09a5c30f…`, `…f6092063…`), confirming three distinct source trees.
5. For Polygon, Sourcify holds an `exact_match` (verified 2026-06-28) whose
   `compilationTarget` is `contracts/DistributionCreatorWithDistributions.sol :
   DistributionCreatorWithDistributions`.

## 3. What the Polygon variant is

`DistributionCreatorWithDistributions` is a documented **Polygon-only legacy extension**: it
subclasses `DistributionCreator` and adds the deprecated `createDistribution` /
`distribution` entry points for the pre-Feb-2024 concentrated-liquidity distribution format.
Its own NatSpec says so: *"Primarily used on Polygon where some creators still utilize the
legacy distribution model"*.

I diffed the base `contracts/DistributionCreator.sol` from that Sourcify bundle against commit
`6055e6b`. The **only** difference is the absence of the `signAndCreateCampaign` alias, which is
itself an inert duplicate of `createCampaign` whose `bytes` argument is discarded. The base
logic is identical.

## 4. Why this is not a vulnerability

- No chain runs pre-audit code; the divergence is between post-audit revisions.
- The A↔B delta (340 B) is exactly one added function, `signAndCreateCampaign`, whose signature
  parameter is unused — it changes no reachable behaviour.
- The Polygon variant's delta is an additive legacy entry point that funnels into the *same*
  `_createCampaign` and therefore the same fee, whitelist, minimum-amount and operator checks.
- I found no predeposited creator balances on mainnet (`creatorBalance` is zero for every
  creator sampled), so the operator-allowance branch of `_pullTokens` holds no value to attack.

## 5. Why it is still worth reporting to Merkl

It is a **trust and verification** problem rather than an exploit:

- An auditor, a bounty reviewer, or a third party verifying Merkl's security posture from the
  public repository will not reproduce what is deployed on four of seven chains, and will not
  find the Polygon contract in the repository **at all**.
- Merkl's own documentation tells integrators that the deployment is the source of truth; here
  the reverse holds — the deployed Polygon artifact has no public source in the Merkl repo, only
  a third-party Sourcify match.

This is exactly the class of observation the mission's Phase 2 ("distinguish verified
architecture from assumptions") exists to surface, and it is the reason the mission's central
conclusion is *"audit the deployment, not the contest snapshot"*.

## 6. Suggested remediation

Publish the source of `DistributionCreatorWithDistributions` (and the exact commit used for each
chain) in the public repository, or in a `deployments/` manifest that pins
`chain → implementation → source commit → runtime hash`. That makes the seven deployments
independently verifiable without relying on a third-party explorer.

## 7. Evidence

- `evidence/crosschain-build-identity.txt` — impl addresses, sizes, provenance, metadata hashes.
- Sourcify exact_match bundle for chain 137, `0x6cf5a6f2…545c` (retrieved 2026-11-19).
- Local compilation of `6055e6b` and `01c99d0` from `AngleProtocol/merkl-contracts`.

## 8. Bounty eligibility

**Not eligible.** Merkl pays for security impact (theft, freezing, reward manipulation,
infrastructure compromise). A build-provenance divergence with no demonstrated attacker
capability does not meet any tier. It is recorded because it materially affects how any other
finding must be scoped, and because it is the single most important fact about this deployment.
