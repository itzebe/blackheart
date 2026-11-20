# Target register

Programs BLACKHEART has independently verified and may research. Each entry
records the official policy, the exact in-scope assets, the testing rules, the
authorization status, and the current investigation status. A target is only
listed as **AUTHORIZED** after its scope was fetched from the official page and
captured verbatim (see `blackheart scope` / `blackheart eligibility`).

Nothing here is invented: every fact below was read from the official program
page, with the retrieval date and a SHA-256 of the retrieved page recorded.

---

## 1. Twyne — Immunefi

| Field | Value |
| --- | --- |
| Program | Twyne |
| Platform | Immunefi |
| Policy URL | https://immunefi.com/bug-bounty/twyne/information/ |
| Submission URL | https://immunefi.com/bug-bounty/twyne/ |
| Page retrieved | 2026-11-11, sha256 `e5c2d2b40c77a0974636af2c97b515ab916507a360a9849715588bc930f4dc5c` |
| Rewards | USDC on Ethereum. Smart Contract Critical: $10,000–$50,000 (10 % of funds directly affected, capped). Primacy of Impact High: $3,000–$10,000 |
| PoC | **Required for all severities** |
| KYC | **Not required** for payout |
| Publication | Responsible Publication Category 3 — approval required before disclosure |
| Safe harbor | Yes (Immunefi safe harbor applies) |

### In-scope assets (Smart Contract)

| Asset | Repository | Status |
| --- | --- | --- |
| AaveV3 aToken wrapper | https://github.com/0xTwyne/aave-v3-aToken-wrapper (pin `797be33e22cce033f6d9c66650d9604ee48fc60d`) | AUTHORIZED |
| Twyne protocol contracts | https://github.com/0xTwyne/twyne-contracts-v1 | AUTHORIZED |

The program page lists 17 total assets (the two repositories above plus deployed
contracts and website assets). Only the two source repositories are researched
here, because they are the parts that can be read and reproduced locally.

### Testing restrictions

- Local, offline analysis and **local-fork** reproduction are permitted and are
  what BLACKHEART performs. `forge test` runs in-process on a fork; nothing is
  broadcast and no production state is touched.
- Live/campaign testing of a deployed asset requires the active-testing gate
  (`blackheart.authz`) to pass for that exact asset.
- Prohibited: denial of service, destructive testing, social engineering, tests
  against third-party infrastructure outside scope, accessing others' private
  data.

### Research method

Public-source review, local static analysis, and local-fork adversarial tests and
stateful invariant fuzzing against real Aave V3 (keyless public RPC). No paid
infrastructure.

### Authorization status

`AUTHORIZED` for public-source review and local-fork reproduction. `PASSIVE_ONLY`
for any activity that would touch a deployed mainnet asset without a fresh,
asset-scoped active-testing authorization.

### Investigation status

INVESTIGATING → strongest candidate **NEEDS_MORE_EVIDENCE** (see
`artifacts/submissions/twyne/aave-wrapper-rebalance-boundary/`). Prior work (PR #30
MPC-001) reached `NEEDS_MORE_EVIDENCE`, not confirmed.

### Prioritization reason

Explicit, well-defined scope; public source; a security-critical transaction and
accounting surface (aToken/share accounting, collateral-vault trust boundary);
deterministic local reproduction possible; no account fee; KYC not required.

---

## 2. Sky (MakerDAO) — Immunefi

| Field | Value |
| --- | --- |
| Program | Sky (MakerDAO) |
| Platform | Immunefi |
| Policy URL | https://immunefi.com/bug-bounty/sky/ |
| Page retrieved | 2026-11-19, sha256 `b92f5a918548953edea098b0047ab959775d65aff19861b59b8ac9d1a463753c` |
| Rewards | Critical $10,000,000 · High $1,000,000 · Medium $50,000 · Low $5,000 |
| PoC | **Required** |
| KYC | Not required |
| Submission fee | None |

### In-scope assets (258, captured verbatim)

Full table with per-asset pinned commits in
`research/sky-agent-stack-01/policy/SCOPE_VERBATIM.md`. Composition:

The agent-stack cluster the mission focused on:

- **PAS** (4): `BeamState`, `Configurator`, `Timelock`, `PASMom` — all pinned to `947e71c`.
- **diamond-pau** (28): 25 facets, `Beacon`, `PAUFactory` (`dev`), `L2_PAU_Factory` (`cbf71b2`).
- **Agent factory** (2): `AdministeredAgentFactory` (`master`), `L2_ADMINISTERED_AGENT_FACTORY`
  (`5e6b52f`).
- **Standalone** (3): `DefaultPAUAssembler`, `SubProxyMethods`, `ValueRegistry`.

The remaining ~221 assets are MakerDAO core, five bridge families, `lockstake`,
`dss-allocator`, `dss-emergency-spells`, `protego`, `sp-beam`, `sky-oapp-oft`, `rwa-toolkit`,
`dss-psm`, `usds`, `sky`, `sdai`, `vote-delegate`, `dss-flappers` and 62 `dss-interfaces`
abstracts. Full per-asset list: `research/sky-agent-stack-01/evidence/immunefi-sky-assets.json`.

**Capture method matters.** The rendered page exposes only page 1 of the asset table;
`?page=N` returns byte-identical HTML. The full array is inside the streamed RSC payload
(`self.__next_f.push([1,"…"])`). Two parses gave wrong counts before the correct one: parsing
HTML gave **12** (MakerDAO core only, missing every PAS/PAU asset), and a regex over the payload
gave **43** because it matched the *audit* records (`{"id","url","date","auditor"}`) instead of
assets. The correct method is to brace-match the `"assets":[` array; real asset IDs are cuid
strings, not numeric. True count: **258**.

**Scope pins commits, not just files.** The L2 entries pin the *audited* commits
(`5e6b52f`, `cbf71b2`) while the deployment registry ships newer builds (`6d09622`,
`b0b7efd`). "Deployed code is unaudited" therefore does not imply "unaudited code is in scope".
`SwapAssetFacet` — the largest post-audit addition and the most attractive target — is **not**
in the table.

### Testing restrictions

- Read-only on-chain probing (`eth_call`, `eth_getStorageAt`, `eth_getCode`, `eth_getLogs`) is
  what BLACKHEART performs. No transaction has been sent; no funds touched.
- Local compile-and-compare for deployment identity is permitted and is the primary technique.
- Prohibited: production DoS, social engineering, attacks requiring leaked credentials,
  unauthorized administrative actions, public disclosure.

### Authorization status

`AUTHORIZED` for public-source review, local build/reproduction, and read-only mainnet
probing. `PASSIVE_ONLY` for anything that would submit a transaction.

### Investigation status

**NO QUALIFYING FINDING** (SKY-AGENT-STACK-01) — but note the coverage honestly: ~12 of 258
assets were reviewed. PAS proven in-scope = audited = deployed, byte-for-byte. Ethereum facets
proven to be the `b0b7efd` build (executable code identical). Nine hypotheses rejected with
root-cause analysis. **Not reviewed:** MakerDAO core, all five bridge families, `lockstake`,
`dss-allocator`, the 12 `dss-emergency-spells`, `SBEBeam`/`FarmOwner`, `protego`, `sp-beam`,
`sky-oapp-oft`, `rwa-toolkit`.
See `research/sky-agent-stack-01/reports/MISSION_REPORT.md`.

---

## Programs evaluated but not selected

| Program | Reason not selected |
| --- | --- |
| Web/API programs with no public source | Cannot be researched without live interaction, which is not authorized for autonomous runs |
| Programs requiring paid infrastructure or identity verification to investigate | Mission constraint: no spend, no unnecessary identity verification just to research |
| Programs with unclear scope | Scope could not be verified verbatim; a target without a verified scope is not researchable |
