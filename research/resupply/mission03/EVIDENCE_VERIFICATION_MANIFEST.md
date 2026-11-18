# Mission 03 — evidence verification manifest

**Purpose.** Record, per material artifact, its **integrity** (checksum) and its **authenticity**
(independent source of truth). A matching checksum is *not* an authenticity proof: it shows only that
a file is unchanged since the manifest was written. Authenticity requires an independent retrieval
(Sourcify) plus a deployment-correspondence check (live runtime bytecode).

**Verified:** 2026-11-18 · by OpenHands agent (on behalf of the user).

| Artifact | Integrity (SHA-256 recorded / verified) | Independent source of truth | Authenticity / deployment correspondence | Status |
|---|---|---|---|---|
| `evidence/deployed_InterestRateCalculatorV2_0xD3d5C6fc.sol` | recorded; verified | Sourcify v2 `contract/1/0xD3d5C6fc…` matchId **32131158** | source byte-equal to Sourcify **and** to live `cast code` (Sourcify `onchainBytecode` == live; sha256 `0cf11051…`); on-chain `version()` = 2.1.1 | **AUTHENTIC + DEPLOYED** |
| `evidence/deployed_BasicVaultOracle_0xa346BA5E.sol` | recorded; verified | Sourcify v2 `contract/1/0xa346BA5E…` matchId 17113571 | source byte-equal to Sourcify **and** to live code | **AUTHENTIC + DEPLOYED** |
| `evidence/deployed_RegistryBasicVaultOracle_0xcb7E25fb.sol` | recorded; verified | Sourcify v2 `contract/1/0xcb7E25fb…` matchId 6838741 | source byte-equal to Sourcify **and** to live code | **AUTHENTIC + DEPLOYED** |
| `evidence/deployed_RouterSwapper_ENSO_0x91dD9F4A.sol` | recorded; verified | Sourcify v2 `contract/1/0x91dD9F4A…` matchId 54450432 | source byte-equal to Sourcify **and** to live code | **AUTHENTIC + DEPLOYED** |
| `evidence/onchain_evidence.txt` | recorded; verified | reproducible `cast` calls (Ethereum mainnet, block 26441023 semantics) | re-observed this pass: IRC `version()`, pair versions, handler params, swapper `approvalsRevoked` | **REPRODUCIBLE** |
| `MISSION03_REPORT.md` | recorded; verified | the artifacts above | each material claim traced to evidence; one disproven explanation corrected | **CLAIMS TRACEABLE** |
| `FINAL_VERIFICATION.md` | recorded; verified | this manifest + Sections 2–4 of that record | n/a (verification record) | **RECORD** |
| `evidence/SHA256SUMS.txt` | (manifest) | — | covers all 5 evidence files; 5/5 pass | **COMPLETE** |
| `SHA256SUMS.txt` (mission root) | (manifest) | — | covers report + verification record + all evidence; 8/8 pass | **COMPLETE** |

**Manifest coverage.** No evidence file is unlisted; no listed file is missing.

**Transaction hashes.** Mission 03 uses none as evidence, so none required confirmation. (Public
transaction hashes elsewhere in the PR are legitimate public-chain evidence and are preserved.)

**Independent source of truth (reproduce):**

```bash
A=0xD3d5C6fc52f3bc29C3aB017d57D9A94A036Ca90f
curl -s "https://sourcify.dev/server/v2/contract/1/$A?fields=sources,matchId,runtimeBytecode"
PATH="$PATH:/home/openhands/.foundry/bin"; cast code "$A" --rpc-url https://eth.drpc.org
```

**Known disclosure (not a secret).** `../mission02/evidence/policy_wayback_20260810.html` is a Wayback
snapshot of the public `docs.resupply.finance/faq/bug-bounties` page and embeds GitBook's public
content-API JWT (expired 2026-08-13, public-content scope). Retained as authentic public evidence.
