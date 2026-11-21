# Bounty watch cycle 20261121T120248Z

- **Started (UTC):** 2026-11-21T12:02:48.923801+00:00
- **Started (Africa/Lagos):** 2026-11-21 13:02:48 Africa/Lagos
- **Duration:** 97.0s
- **Targets monitored:** 43 (registry: 43)
- **Exit code:** 2 (0 = no change, 1 = change, 2 = source failure/incomplete)

## Summary

| status | count |
| --- | ---: |
| NEW ACTIONABLE CHANGE | 0 |
| INVESTIGATE | 0 |
| WATCH | 0 |
| POLICY BLOCKED | 0 |
| KNOWN / DUPLICATE | 0 |
| SOURCE INACCESSIBLE | 1 |
| NO CHANGE | 42 |
| events | 1 |
| deduplicated repeats | 1 |
| source failures | 1 |

## Per-target status

| target | group | program | policy | repos | contracts | events | status |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| `lido` | A | ACTIVE | 2 | 1 | 17 | 0 | NO CHANGE |
| `safe` | A | CLOSED | 2 | 3 | 4 | 0 | NO CHANGE |
| `phala` | A | ACTIVE | 3 | 2 | 0 | 0 | NO CHANGE |
| `zircuit` | A | ACTIVE | 2 | 2 | 12 | 0 | NO CHANGE |
| `frax` | A | ACTIVE | 1 | 2 | 11 | 0 | NO CHANGE |
| `whitechain` | A | ACTIVE | 1 | 1 | 4 | 0 | NO CHANGE |
| `ticko` | A | TESTNET_ONLY | 2 | 0 | 0 | 0 | NO CHANGE |
| `cygnus` | B | ACTIVE | 1 | 0 | 0 | 0 | NO CHANGE |
| `across` | B | ACTIVE | 2 | 1 | 3 | 0 | NO CHANGE |
| `bnb` | B | ACTIVE | 2 | 1 | 0 | 0 | NO CHANGE |
| `morpheus` | B | ACTIVE | 2 | 2 | 8 | 0 | NO CHANGE |
| `opensea` | B | ACTIVE | 1 | 1 | 0 | 0 | NO CHANGE |
| `uniswap` | B | ACTIVE | 2 | 3 | 7 | 0 | NO CHANGE |
| `folks` | B | ACTIVE | 2 | 3 | 0 | 0 | NO CHANGE |
| `fairscale` | B | NO_PUBLIC_PROGRAM_FOUND | 0 | 0 | 0 | 0 | NO CHANGE |
| `panta` | B | NO_PUBLIC_PROGRAM_FOUND | 0 | 0 | 0 | 0 | NO CHANGE |
| `nectarfi` | B | NO_PUBLIC_PROGRAM_FOUND | 0 | 0 | 0 | 0 | NO CHANGE |
| `plether` | C | AUDIT_COMPETITION | 1 | 0 | 0 | 0 | NO CHANGE |
| `coingecko` | C | ACTIVE | 2 | 0 | 0 | 0 | NO CHANGE |
| `anambra` | C | NO_PUBLIC_PROGRAM_FOUND | 0 | 0 | 0 | 0 | NO CHANGE |
| `dao-contributor` | C | NO_PUBLIC_PROGRAM_FOUND | 0 | 0 | 0 | 0 | NO CHANGE |
| `laborx` | C | NO_PUBLIC_PROGRAM_FOUND | 0 | 0 | 0 | 0 | NO CHANGE |
| `galxe` | C | UNVERIFIED | 2 | 0 | 0 | 0 | NO CHANGE |
| `layer3` | C | ACTIVE | 1 | 1 | 1 | 0 | NO CHANGE |
| `elastic` | C | ACTIVE | 1 | 1 | 0 | 0 | NO CHANGE |
| `mercadolibre` | C | ACTIVE | 1 | 0 | 0 | 0 | NO CHANGE |
| `grab` | C | ACTIVE | 1 | 0 | 0 | 0 | NO CHANGE |
| `spotify` | C | ACTIVE | 1 | 1 | 0 | 0 | NO CHANGE |
| `reddit` | C | ACTIVE | 1 | 0 | 0 | 0 | NO CHANGE |
| `vercel` | C | ACTIVE | 1 | 1 | 0 | 0 | NO CHANGE |
| `alchemix` | C | ACTIVE | 2 | 3 | 0 | 0 | NO CHANGE |
| `babylon` | C | ACTIVE | 2 | 1 | 0 | 0 | NO CHANGE |
| `github-security` | D | ACTIVE | 1 | 0 | 0 | 0 | NO CHANGE |
| `patchstack` | D | ACTIVE | 1 | 0 | 0 | 0 | NO CHANGE |
| `hackerone` | D | ACTIVE | 1 | 0 | 0 | 0 | NO CHANGE |
| `bugcrowd` | D | ACTIVE | 1 | 0 | 0 | 0 | NO CHANGE |
| `intigriti` | D | ACTIVE | 1 | 0 | 0 | 0 | NO CHANGE |
| `yeswehack` | D | ACTIVE | 1 | 0 | 0 | 0 | NO CHANGE |
| `immunefi` | D | ACTIVE | 1 | 0 | 0 | 0 | NO CHANGE |
| `hackenproof` | D | ACTIVE | 1 | 0 | 0 | 0 | NO CHANGE |
| `openbugbounty` | D | ACTIVE | 1 | 0 | 0 | 1 | NO CHANGE |
| `bugbase` | D | ACTIVE | 1 | 0 | 0 | 0 | NO CHANGE |
| `bugrap` | D | ACTIVE | 1 | 0 | 0 | 0 | NO CHANGE |

## Target records

### Lido Finance (`lido`)

- Group: A; value class: high; program: **ACTIVE**
- Focus: stVaults, VaultHub, StakingVault, OperatorGrid, WithdrawalQueue, Accounting, Burner, Lido, LazyOracle, AccountingOracle, StakingRouter, PredepositGuarantee
- Official policy:
  - [program] https://immunefi.com/bug-bounty/lido/information/
  - [scope] https://immunefi.com/bug-bounty/lido/scope/
- Repositories: `lidofinance/core`
- Contracts: `lido-locator` (1), `lido-steth` (1), `lido-steth-impl` (1), `lido-wsteth` (1), `lido-accounting` (1), `lido-withdrawal-queue` (1), `lido-withdrawal-vault` (1), `lido-burner` (1), `lido-vault-hub` (1), `lido-predeposit-guarantee` (1), `lido-operator-grid` (1), `lido-lazy-oracle` (1), `lido-accounting-oracle` (1), `lido-staking-router` (1), `lido-staking-vault-factory` (1), `lido-validators-exit-bus-oracle` (1), `lido-hash-consensus` (1)
- Restrictions: Revalidate current program scope and deployed-release requirements before testing.; Prioritise stVaults, VaultHub, StakingVault, OperatorGrid, WithdrawalQueue, Accounting, Burner, Lido, LazyOracle, AccountingOracle, StakingRouter and PredepositGuarantee.
- Eligibility notes: Immunefi program; platform participation is excluded by the operator.; AI-agent permission not stated in the registry; review policy before any action.

### Safe (`safe`)

- Group: A; value class: high; program: **CLOSED**
- Focus: safe-smart-account, approved hash, nonce, signature
- Official policy:
  - [program] https://docs.safefoundation.org/security/bug-bounty
  - [program] https://docs.safe.global/advanced/smart-account-bug-bounty
- Repositories: `safe-fndn/safe-smart-account`, `safe-global/safe-deployments`, `safe-global/safe-wallet-monorepo`
- Contracts: `safe-singleton-1.4.1` (1), `safe-proxy-factory-1.4.1` (1), `safe-fallback-handler-1.4.1` (1), `safe-multisend-1.4.1` (1)
- Restrictions: Do not recycle the already-public/fixed approved-hash replay issue #187.; Do not reopen previously exhausted non-payable paths without materially new evidence.
- Eligibility notes: Prior research recorded the Safe Foundation program closed until 2026-12-01; re-check on/after that date.; Do not treat the reachable docs page as an active program without re-verification.

### Phala Network / Phala Cloud (`phala`)

- Group: A; value class: medium; program: **ACTIVE**
- Focus: KMS, secret sealing, CLI, SDK, key substitution
- Official policy:
  - [security-policy] https://github.com/Phala-Network/phala-cloud/security/policy
  - [security-policy] https://github.com/Phala-Network/phala-blockchain/blob/master/docs/responsible-disclosure.md
  - [program] https://github.com/Phala-Network/bounty-program
- Repositories: `Phala-Network/phala-blockchain`, `Phala-Network/phala-cloud`
- Restrictions: Monitor Phala Cloud KMS, secret sealing, CLI, SDK and key-substitution security.; Include PHALA-001 remediation changes but never re-report PHALA-001 as new.
- Eligibility notes: Responsible-disclosure policy and bounty-program repository; no third-party platform confirmed.; AI-agent permission not stated; review before action.
- Gaps: no verified contract address recorded

### Zircuit (`zircuit`)

- Group: A; value class: high; program: **ACTIVE**
- Focus: bridge, withdrawal, NAV, price per share, accounting
- Official policy:
  - [program] https://docs.zircuit.com/info/security/bug-bounty
  - [scope] https://docs.zircuit.com/info/security/bug-bounty-zircuit-core
- Repositories: `zircuit-labs/zkr-monorepo-public`, `zircuit-labs/consensus-proxy`
- Contracts: `zircuit-l1-cross-domain-messenger` (1), `zircuit-l1-standard-bridge` (1), `zircuit-proxy-admin` (1), `zircuit-system-config` (1), `zircuit-sp1-verifier-gateway` (1), `zircuit-optimism-portal` (1), `zircuit-mintable-erc20-factory` (1), `zircuit-l2-output-oracle` (1), `zircuit-l1-erc721-bridge` (1), `zircuit-superchain-config` (1), `zircuit-resolver-registry` (1), `zircuit-crisis-control-registry` (1)
- Restrictions: The previous delayed NAV / stale PPS issue is explicitly excluded and must never be recycled.
- Eligibility notes: Official docs program; AI-agent permission not stated.

### Frax Finance (`frax`)

- Group: A; value class: high; program: **ACTIVE**
- Focus: Fraxlend, Fraxswap, frxETH, Flox
- Official policy:
  - [program] https://docs.frax.finance/smart-contracts/bug-bounty
- Repositories: `FraxFinance/frax-solidity`, `FraxFinance/fraxtal`
- Contracts: `frax-token` (1), `fxs-token` (1), `frxeth-token` (1), `sfrxeth-token` (1), `sfrax-token` (1), `vefxs` (1), `fpi-token` (1), `fpis-token` (1), `fraxswap-factory-v2` (1), `fraxswap-router-v2` (1), `fraxlend-pair-frax-fxs` (1)
- Restrictions: FraxNet, Hop v2 and FXB were previously reviewed without an attacker-profitable live-deployment path.; Require concrete new code, deployment or state changes before reopening those paths.; Also monitor Fraxlend, Fraxswap, frxETH and Flox.
- Eligibility notes: Official docs program; AI-agent permission not stated.

### Whitechain Bridge (`whitechain`)

- Group: A; value class: high; program: **ACTIVE**
- Focus: signature verification, replay protection, authorization, cross-chain accounting, UUPS upgrade, mapper
- Official policy:
  - [program] https://hackenproof.com/programs/whitechain-bridge
- Repositories: `whitechain-labs/bridge-contracts`
- Contracts: `whitechain-bridge-eth` (1), `whitechain-mapper-eth` (1), `whitechain-bridge-l2` (1875), `whitechain-mapper-l2` (1875)
- Restrictions: Smart-contract scope only (WCH-ETH Bridge, WCH-TRON Bridge, Mapper and direct dependencies).; Strict confidentiality; no public disclosure.; Investigate signature verification, replay protection, authorization, cross-chain accounting and UUPS upgrades.
- Eligibility notes: HackenProof program; platform participation is excluded by the operator.; AI-agent permission not stated.

### Ticko (`ticko`)

- Group: A; value class: medium; program: **TESTNET_ONLY**
- Focus: testnet, authorization
- Official policy:
  - [program] https://docs.ticko.xyz/resources/ticko-bug-bounty.md
  - [program] https://bug-bounties.as93.net/ticko/
- Restrictions: Testnet only. The official page: "Do not test on Ticko Mainnet or any production system." Reports based on production testing are disqualified.; Ticko Mainnet (Beta) is in scope as impact, not as a testing target: real-funds vulnerabilities are assessed by Mainnet standards, but testing there is prohibited activity.; Beta limits published before a report (e.g. the deposit cap) are not vulnerabilities; bypassing them is.; No AI-agent participation is stated; do not treat silence as authorization.
- Eligibility notes: Official policy is silent on AI-agent participation; unknown is not permission.; KYC/KYB, sanctions screening and USDT payout are required.; Submission is by direct email to security@ticko.market, not a third-party platform.
- Gaps: no verified contract address recorded; no verified repository recorded

### Cygnus Finance (`cygnus`)

- Group: B; value class: medium; program: **ACTIVE**
- Focus: collateral, liquidation, accounting, oracle
- Official policy:
  - [program] https://wiki.cygnus.finance/whitepaper/cygnus-network/bug-bounty
- Restrictions: No verified public repository or contract address recorded; revalidate scope before any action.
- Eligibility notes: Official wiki program; AI-agent permission not stated.
- Gaps: no verified contract address recorded; no verified repository recorded

### Across Protocol (`across`)

- Group: B; value class: high; program: **ACTIVE**
- Focus: SpokePool, HubPool, relayer, cross-chain accounting, signature
- Official policy:
  - [program] https://docs.across.to/introduction/bug-bounty
  - [program] https://docs.across.to/resources/bug-bounty
- Repositories: `across-protocol/contracts`
- Contracts: `across-hub-pool` (1), `across-spoke-mainnet` (1), `across-periphery` (1)
- Restrictions: Revalidate scope and deployed-release requirements before testing.
- Eligibility notes: Official docs program; AI-agent permission not stated.

### BNB Chain (`bnb`)

- Group: B; value class: high; program: **ACTIVE**
- Focus: consensus, bridge, cross-chain, validator
- Official policy:
  - [program] https://bugbounty.bnbchain.org/
  - [scope] https://bugbounty.bnbchain.org/scope-policy
- Repositories: `bnb-chain/bsc`
- Restrictions: No verified contract inventory recorded; chain-level and repository monitoring only.
- Eligibility notes: Official program; AI-agent permission not stated.
- Gaps: no verified contract address recorded

### Morpheus (`morpheus`)

- Group: B; value class: high; program: **ACTIVE**
- Focus: BuildersV4, BuildersTreasuryV2, RewardPool, FeeConfig, Distribution
- Official policy:
  - [program] https://gitbook.mor.org/security-audits/morpheus-bug-bounty-program
  - [program] https://github.com/MorpheusAIs/Docs/blob/main/Security%20Audit%20Reports/Bug%20Bounty%20Program.md
- Repositories: `MorpheusAIs/SmartContracts`, `MorpheusAIs/Docs`
- Contracts: `morpheus-buildersv4-arbitrum` (42161), `morpheus-treasuryv2-arbitrum` (42161), `morpheus-feeconfig-arbitrum` (42161), `morpheus-rewardpool-arbitrum` (42161), `morpheus-buildersv4-base` (8453), `morpheus-treasuryv2-base` (8453), `morpheus-feeconfig-base` (8453), `morpheus-rewardpool-base` (8453)
- Restrictions: Previously identified Base target families: BuildersV4, BuildersTreasuryV2, RewardPool, FeeConfig and the Distribution library.; Revalidate the current official scope and deployed addresses before any action.
- Eligibility notes: Official GitBook program; AI-agent permission not stated.

### OpenSea (`opensea`)

- Group: B; value class: high; program: **ACTIVE**
- Focus: Seaport, fulfillment, signature, order, marketplace
- Official policy:
  - [program] https://hackerone.com/opensea
- Repositories: `ProjectOpenSea/seaport`
- Restrictions: Verify current program scope, AI-agent restrictions and Seaport testing requirements before any action.
- Eligibility notes: HackerOne program; platform participation is excluded by the operator.; AI-agent permission not stated.
- Gaps: no verified contract address recorded

### Uniswap (`uniswap`)

- Group: B; value class: high; program: **ACTIVE**
- Focus: v4-core, PoolManager, hooks, flash accounting, Permit2
- Official policy:
  - [program] https://blog.uniswap.org/v4-bug-bounty
  - [program] https://github.com/Uniswap/v3-core/blob/main/bug-bounty.md
- Repositories: `Uniswap/v4-core`, `Uniswap/v3-core`, `Uniswap/v2-core`
- Contracts: `uniswap-v4-poolmanager` (1), `uniswap-v4-position-manager` (1), `uniswap-v4-position-descriptor` (1), `uniswap-v4-quoter` (1), `uniswap-v4-state-view` (1), `uniswap-universal-router` (1), `permit2` (1)
- Restrictions: A bug bounty is not a licence to test mainnet; local-fork validation only.
- Eligibility notes: Official program; AI-agent permission not stated.

### Folks Finance (`folks`)

- Group: B; value class: high; program: **ACTIVE**
- Focus: lending, liquidation, cross-chain, staking
- Official policy:
  - [program] https://immunefi.com/bug-bounty/folksfinance/information/
  - [scope] https://immunefi.com/bug-bounty/folksfinance/scope/
- Repositories: `Folks-Finance/xchain-contracts`, `Folks-Finance/folks-router`, `Folks-Finance/folks-staking-contracts`
- Restrictions: No verified deployed address inventory recorded; repository and policy monitoring only.
- Eligibility notes: Immunefi program; platform participation is excluded by the operator.; AI-agent permission not stated.
- Gaps: no verified contract address recorded

### FairScale (`fairscale`)

- Group: B; value class: low; program: **NO_PUBLIC_PROGRAM_FOUND**
- Restrictions: No official bounty program or official repository was confirmed.
- Eligibility notes: No official bounty program or official repository was confirmed.
- Gaps: no verified contract address recorded; no official policy URL recorded; no verified repository recorded

### Panta (`panta`)

- Group: B; value class: low; program: **NO_PUBLIC_PROGRAM_FOUND**
- Restrictions: No official bounty program was confirmed; only a Panta x NectarFi trading competition was found.
- Eligibility notes: No official bounty program was confirmed; only a Panta x NectarFi trading competition was found.
- Gaps: no verified contract address recorded; no official policy URL recorded; no verified repository recorded

### NectarFi (`nectarfi`)

- Group: B; value class: low; program: **NO_PUBLIC_PROGRAM_FOUND**
- Restrictions: No official bounty program was confirmed; only a Panta x NectarFi trading competition was found.
- Eligibility notes: No official bounty program was confirmed; only a Panta x NectarFi trading competition was found.
- Gaps: no verified contract address recorded; no official policy URL recorded; no verified repository recorded

### Plether (`plether`)

- Group: C; value class: medium; program: **AUDIT_COMPETITION**
- Focus: perpetuals, oracle, liquidation
- Official policy:
  - [program] https://immunefi.com/audit-competition/plether/information/
- Restrictions: An audit competition has its own rules and deadline; do not treat it as a standing program.
- Eligibility notes: Immunefi audit competition, not a standing bug bounty.; Platform participation is excluded by the operator.
- Gaps: no verified contract address recorded; no verified repository recorded

### CoinGecko (`coingecko`)

- Group: C; value class: medium; program: **ACTIVE**
- Focus: api, web, authentication
- Official policy:
  - [program] https://support.coingecko.com/hc/en-us/articles/4539176152089-How-Can-I-Participate-in-the-CoinGecko-Bug-Bounty-Program
  - [program] https://hackenproof.com/programs/coingecko
- Restrictions: Passive monitoring; no official repository confirmed.
- Eligibility notes: HackenProof program; platform participation is excluded by the operator.; AI-agent permission not stated.
- Gaps: no verified contract address recorded; no verified repository recorded

### Anambra (`anambra`)

- Group: C; value class: low; program: **NO_PUBLIC_PROGRAM_FOUND**
- Restrictions: No official program confirmed.
- Eligibility notes: No official bounty program was confirmed by search.
- Gaps: no verified contract address recorded; no official policy URL recorded; no verified repository recorded

### DAO Contributor (`dao-contributor`)

- Group: C; value class: low; program: **NO_PUBLIC_PROGRAM_FOUND**
- Restrictions: No official program confirmed.
- Eligibility notes: No official bounty program was confirmed by search.
- Gaps: no verified contract address recorded; no official policy URL recorded; no verified repository recorded

### LaborX (`laborx`)

- Group: C; value class: low; program: **NO_PUBLIC_PROGRAM_FOUND**
- Restrictions: No official program confirmed.
- Eligibility notes: No official bounty program was confirmed by search.
- Gaps: no verified contract address recorded; no official policy URL recorded; no verified repository recorded

### Galxe (`galxe`)

- Group: C; value class: medium; program: **UNVERIFIED**
- Focus: contracts, quest, api
- Official policy:
  - [program] https://bountiesalert.com/program/galxe-com
  - [program] https://forum.gravity.xyz/t/galxe-bug-bounty/29509
- Restrictions: Do not treat a third-party listing as authorization.
- Eligibility notes: Only third-party listings and a community forum were found; no official program page confirmed.
- Gaps: no verified contract address recorded; no verified repository recorded

### Layer3 (`layer3`)

- Group: C; value class: medium; program: **ACTIVE**
- Focus: CUBE, mint, signature, escrow
- Official policy:
  - [program] https://hackenproof.com/companies/layer3
- Repositories: `layer3xyz/cubes`
- Contracts: `layer3-cube-base` (8453)
- Restrictions: CUBE contract is deployed at the same address on many chains; only Base is recorded.
- Eligibility notes: HackenProof program; platform participation is excluded by the operator.; AI-agent permission not stated.

### Elastic (`elastic`)

- Group: C; value class: medium; program: **ACTIVE**
- Official policy:
  - [program] https://hackerone.com/elastic
- Repositories: `elastic/elasticsearch`
- Restrictions: HackerOne program; platform participation is excluded by the operator.; Passive monitoring only.
- Eligibility notes: HackerOne program; AI-agent permission not stated.
- Gaps: no verified contract address recorded

### MercadoLibre (`mercadolibre`)

- Group: C; value class: medium; program: **ACTIVE**
- Official policy:
  - [program] https://hackerone.com/mercadolibre
- Restrictions: HackerOne program; platform participation is excluded by the operator.; Passive monitoring only.; Do not revive the known inscripcion.mercadolibre.com false positive without materially new evidence.
- Eligibility notes: HackerOne program; AI-agent permission not stated.
- Gaps: no verified contract address recorded; no verified repository recorded

### Grab (`grab`)

- Group: C; value class: medium; program: **ACTIVE**
- Official policy:
  - [program] https://hackerone.com/grab
- Restrictions: HackerOne program; platform participation is excluded by the operator.; Passive monitoring only.; Do not revive the known cdn.grab.com false positive without materially new evidence.
- Eligibility notes: HackerOne program; AI-agent permission not stated.
- Gaps: no verified contract address recorded; no verified repository recorded

### Spotify (`spotify`)

- Group: C; value class: medium; program: **ACTIVE**
- Official policy:
  - [program] https://hackerone.com/spotify
- Repositories: `backstage/backstage`
- Restrictions: HackerOne program; platform participation is excluded by the operator.; Passive monitoring only.
- Eligibility notes: HackerOne program; AI-agent permission not stated.
- Gaps: no verified contract address recorded

### Reddit (`reddit`)

- Group: C; value class: medium; program: **ACTIVE**
- Official policy:
  - [program] https://hackerone.com/reddit
- Restrictions: HackerOne program; platform participation is excluded by the operator.; Passive monitoring only.; reddit/baseplate is archived (last push 2025-03-24); no active code repository is monitored.
- Eligibility notes: HackerOne program; AI-agent permission not stated.
- Gaps: no verified contract address recorded; no verified repository recorded

### Vercel (`vercel`)

- Group: C; value class: medium; program: **ACTIVE**
- Official policy:
  - [program] https://hackerone.com/vercel
- Repositories: `vercel/next.js`
- Restrictions: HackerOne program; platform participation is excluded by the operator.; Passive monitoring only.
- Eligibility notes: HackerOne program; AI-agent permission not stated.
- Gaps: no verified contract address recorded

### Alchemix (`alchemix`)

- Group: C; value class: high; program: **ACTIVE**
- Focus: alUSD, alETH, transmuter, accounting, oracle
- Official policy:
  - [program] https://immunefi.com/bug-bounty/alchemix-1/information/
  - [scope] https://immunefi.com/bug-bounty/alchemix-1/scope/
- Repositories: `alchemix-finance/v3`, `alchemix-finance/v2-foundry`, `alchemix-finance/twap-oracle`
- Restrictions: No verified deployed address inventory recorded; repository and policy monitoring only.
- Eligibility notes: Immunefi program; platform participation is excluded by the operator.; AI-agent permission not stated.
- Gaps: repository alchemix-finance/twap-oracle is empty (no commits); no verified contract address recorded

### Babylon (`babylon`)

- Group: C; value class: high; program: **ACTIVE**
- Focus: Bitcoin staking, finality, slashing, accounting
- Official policy:
  - [program] https://docs.babylonlabs.io/guides/security/bug_bounties/
  - [security-policy] https://github.com/babylonlabs-io/babylon/security
- Repositories: `babylonlabs-io/babylon`
- Restrictions: Babylon is a Cosmos chain; EVM contract monitoring does not apply.
- Eligibility notes: Official docs program; the Immunefi slug returned 404 during verification.; AI-agent permission not stated.
- Gaps: no verified contract address recorded

### GitHub Security Bug Bounty (`github-security`)

- Group: D; value class: low; program: **ACTIVE**
- Official policy:
  - [platform] https://bounty.github.com/
- Restrictions: Treat platform listings as discovery only; confirm the official program policy independently.
- Eligibility notes: Discovery platform: a source for official program information, never automatic authorization.
- Gaps: no verified contract address recorded; no verified repository recorded

### Patchstack (`patchstack`)

- Group: D; value class: low; program: **ACTIVE**
- Official policy:
  - [platform] https://patchstack.com/bug-bounty/
- Restrictions: Treat platform listings as discovery only; confirm the official program policy independently.
- Eligibility notes: Discovery platform: a source for official program information, never automatic authorization.
- Gaps: no verified contract address recorded; no verified repository recorded

### HackerOne (`hackerone`)

- Group: D; value class: low; program: **ACTIVE**
- Official policy:
  - [platform] https://hackerone.com/
- Restrictions: Treat platform listings as discovery only; confirm the official program policy independently.
- Eligibility notes: Discovery platform: a source for official program information, never automatic authorization.
- Gaps: no verified contract address recorded; no verified repository recorded

### Bugcrowd (`bugcrowd`)

- Group: D; value class: low; program: **ACTIVE**
- Official policy:
  - [platform] https://www.bugcrowd.com/
- Restrictions: Treat platform listings as discovery only; confirm the official program policy independently.
- Eligibility notes: Discovery platform: a source for official program information, never automatic authorization.
- Gaps: no verified contract address recorded; no verified repository recorded

### Intigriti (`intigriti`)

- Group: D; value class: low; program: **ACTIVE**
- Official policy:
  - [platform] https://www.intigriti.com/
- Restrictions: Treat platform listings as discovery only; confirm the official program policy independently.
- Eligibility notes: Discovery platform: a source for official program information, never automatic authorization.
- Gaps: no verified contract address recorded; no verified repository recorded

### YesWeHack (`yeswehack`)

- Group: D; value class: low; program: **ACTIVE**
- Official policy:
  - [platform] https://www.yeswehack.com/
- Restrictions: Treat platform listings as discovery only; confirm the official program policy independently.
- Eligibility notes: Discovery platform: a source for official program information, never automatic authorization.
- Gaps: no verified contract address recorded; no verified repository recorded

### Immunefi (`immunefi`)

- Group: D; value class: low; program: **ACTIVE**
- Official policy:
  - [platform] https://immunefi.com/
- Restrictions: Treat platform listings as discovery only; confirm the official program policy independently.
- Eligibility notes: Discovery platform: a source for official program information, never automatic authorization.
- Gaps: no verified contract address recorded; no verified repository recorded

### HackenProof (`hackenproof`)

- Group: D; value class: low; program: **ACTIVE**
- Official policy:
  - [platform] https://hackenproof.com/
- Restrictions: Treat platform listings as discovery only; confirm the official program policy independently.
- Eligibility notes: Discovery platform: a source for official program information, never automatic authorization.
- Gaps: no verified contract address recorded; no verified repository recorded

### Open Bug Bounty (`openbugbounty`)

- Group: D; value class: low; program: **ACTIVE**
- Official policy:
  - [platform] https://www.openbugbounty.org/
- Restrictions: Treat platform listings as discovery only; confirm the official program policy independently.
- Eligibility notes: Discovery platform: a source for official program information, never automatic authorization.
- Gaps: no verified contract address recorded; no verified repository recorded
- Failures: policy https://www.openbugbounty.org/: HTTP 403

### Bugbase (`bugbase`)

- Group: D; value class: low; program: **ACTIVE**
- Official policy:
  - [platform] https://bugbase.ai/
- Restrictions: Treat platform listings as discovery only; confirm the official program policy independently.
- Eligibility notes: Discovery platform: a source for official program information, never automatic authorization.
- Gaps: no verified contract address recorded; no verified repository recorded

### BugRap (`bugrap`)

- Group: D; value class: low; program: **ACTIVE**
- Official policy:
  - [platform] https://bugrap.io/
- Restrictions: Treat platform listings as discovery only; confirm the official program policy independently.
- Eligibility notes: Discovery platform: a source for official program information, never automatic authorization.
- Gaps: no verified contract address recorded; no verified repository recorded

## Honesty notes

- A repository commit, tag or release is **not** deployment evidence. Only the on-chain runtime fingerprint establishes that deployed code changed.
- A detected change is a **lead**, not a vulnerability. No finding is confirmed by this report; confirmation requires a reproduction and independent review.
- A source failure is a **gap**. It is never reported as "no change".
- Participation gates are recorded per program; no target is authorized for testing or submission unless its registry record says so explicitly.
