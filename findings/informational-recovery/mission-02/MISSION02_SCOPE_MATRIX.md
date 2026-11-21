# MISSION 02 — Scope matrix

## 1. Sources and retrieval

| source | url | retrieved | artefact |
|---|---|---|---|
| UMA bug bounty policy | https://docs.uma.xyz/resources/audit-and-bug-bounty-programs | 2026-11-21 | `evidence/policy_page_2026-11-21.html` (561,488 B, `sha256 ade5e615cd943c94…`), text extract alongside |
| Official network manifests | `UMAprotocol/protocol` @ master, `packages/core/networks/*.json` | 2026-11-21 | 28 chains, 497 entries, 62 contract names (`evidence/manifest_extract.md`) |
| Managed OO deployment guide | `UMAprotocol/managed-oracle` @ `24a5930b`, `script/README.md` | 2026-11-21 | names Polygon impl `0x3555e39a…` (superseded — see C-1) |
| Polymarket reporter address | `UMAprotocol/oo-dispute-cli` @ master, `src/constants.ts` | 2026-11-21 | `POLYMARKET_V2_OO_REPORTER = 0x53703dd6…` |

The policy page was re-fetched on mission day. Every in-scope, out-of-scope and severity phrase
quoted below is present in both the 2026-11-21 fetch and the 2026-11-18 archive capture
(`research/uma-protocol-03/evidence/bounty_policy_page.txt`), so the policy has not changed
between the two missions.

## 2. The policy, verbatim

> The scope of our bug bounty program includes any and all of UMA's production smart contracts. It
> does not include known issues with the intended behavior.

> **In scope**
> * All UMA, Oval, or Across smart contracts that are deployed to mainnet or are otherwise noted
>   as being applicable.
> * Bot or other offchain code to support deployed smart contracts.

> **Examples of what's in scope:**
> * Being able to steal funds
> * Being able to freeze funds or render them inaccessible by their owners

> **Out of scope:**
> * Issues that have already been submitted by another user or are already known to the UMA team
>   * Note: this includes bugs known to the UMA team, but have not been disclosed due to active
>     mitigation efforts.
> * Vulnerabilities in contracts built on top of the protocol by third-party developers (such as
>   smart contract wallets)
> * Vulnerabilities that require ownership of an admin key
> * Any files, modules or libraries other than the ones mentioned above
> * More efficient gas solutions (although these suggestions are appreciated)
> * Any points listed as an already known weaknesses
> * Any points listed in an audit report

> | Severity | Reward amount in USD |
> | Low | $250 |
> | Medium | $3,000 |
> | High | $10,000 |
> | Critical | up to $1,000,000 |

> Severity is calculated according to the OWASP risk rating model based on Impact and Likelihood.

> Please email your submissions to <bugs@umaproject.org>. The submission must include clear and
> concise steps to reproduce the discovered vulnerability.

> Keep the details of any discovered vulnerabilities confidential until they are publicly announced
> by Risk Labs.

> Public disclosure of the bug or the indication of an intention to exploit it on Mainnet will make
> the report ineligible for a bounty.

**Operator exclusion.** The policy's in-scope bullet names Across. This mission excludes Across
completely by instruction: no Across contract was inspected, no Across evidence was reused, and
no Across candidate is ranked here.

## 3. Deployment census (what actually exists)

| target | official manifest | on-chain instance | decision |
|---|---|---|---|
| `VotingV2` | yes — chains 1, 5, 11155111 | chain 1 `0x004395ed…`, 22,904 B, not a proxy | **in scope, investigated** |
| `OOReporter` / `PolymarketOOReporter` | **no** — 0 of 28 manifests | chain 137 proxy `0x53703Dd6…` → impl `0x7064116a…` | **in scope (UMA-deployed), investigated** |
| `SignedProposer` | **no** — 0 of 28 manifests | none located | **source-only → class D** |
| `ManagedOptimisticOracleV2` | not in `protocol` manifests | chain 137 proxy `0x2C0367a9…` → impl `0x8c7556a4…` | **in scope (UMA-deployed), investigated** |
| `SuperbondEscalationManager` (Mission 01) | no | none | class C, unchanged |

The absence of `OOReporter` and `SignedProposer` from the `protocol` manifests is a fact about the
manifests, not about deployment: `managed-oracle` is a separate repository and the reporter is
deployed and reachable. `SignedProposer`, by contrast, has neither a manifest entry nor a located
address, so it fails the deployment gate.

## 4. Eligibility matrix (mission §3, criteria A–H)

### 4.1 `VotingV2` — `0x004395edb43EFca9885CEdad51EC9fAf93Bd34ac` (chain 1)

| | criterion | result |
|---|---|---|
| A | identifiable deployed address | yes, official manifest |
| B | verified identity and implementation | yes — 22,904 B, solc 0.8.16, not a proxy, source == master |
| C | within eligible scope | yes — UMA production contract deployed to mainnet |
| D | reachable unprivileged attack path | partial — `disputePrice`-class calls do not exist here; the permissionless surface is `updateTrackers*` / `processResolvablePriceRequests*` |
| E | reproducible exploit | **no** |
| F | demonstrable invariant violation | **no** |
| G | measurable impact on an eligible asset | **no** |
| H | novelty vs audits/issues/fixes | n/a without E–G |

### 4.2 `PolymarketOOReporter` — proxy `0x53703Dd6129d723066b6362510E5aE2fECd48218` (chain 137)

| | criterion | result |
|---|---|---|
| A | identifiable deployed address | yes — UMA's own dispute CLI + on-chain code |
| B | verified identity and implementation | yes — ERC-1967 → `0x7064116a…`, 14,370 B, source == master |
| C | within eligible scope | yes — UMA-deployed production contract (USDC.e float, live requests) |
| D | reachable unprivileged attack path | **no** — every mutating entry point is role-gated (see attack-surface map) |
| E | reproducible exploit | **no** |
| F | demonstrable invariant violation | **no** |
| G | measurable impact | **no** |
| H | novelty | n/a |

### 4.3 `ManagedOptimisticOracleV2` — proxy `0x2C0367a9DB231dDeBd88a94b4f6461a6e47C58B1` (chain 137)

| | criterion | result |
|---|---|---|
| A | identifiable deployed address | yes |
| B | verified identity and implementation | yes — EIP-1967 → `0x8c7556a4…`, 24,524 B, source == master |
| C | within eligible scope | yes |
| D | reachable unprivileged attack path | only `disputePrice` (bond at risk) — no free path |
| E | reproducible exploit | **no** |
| F | demonstrable invariant violation | **no** |
| G | measurable impact | **no** |
| H | novelty | n/a |

### 4.4 `SignedProposer` — no deployment

Fails criterion A. Source reviewed anyway (Priority C of the brief) and every entry point found
role-gated; recorded as class D in the ledger.

## 5. Conclusion of the scope pass

Three contracts pass A–C. None passes D–G. The eligibility question that decides this mission is
therefore *reachability*, and it is answered in `MISSION02_ATTACK_SURFACE_MAP.md` and tested in
`MISSION02_TEST_RESULTS.md`.
