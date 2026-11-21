# MISSION 02 — Deployment verification

Everything here was read from public RPC and public verifiers on 2026-11-21. No transaction was
sent. `evidence/deployment_facts.json` is the machine-readable form of this document.

## 0. Method

For each target:

1. Resolve the address from an official manifest or from UMA's own tooling.
2. `eth_getCode` at `latest`; record length and `sha256` of the runtime bytecode.
3. Read the EIP-1967 implementation slot
   `0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc` (and the admin slot) to
   find what a proxy actually delegates to.
4. Fetch the **verified source of that implementation** from Sourcify v2
   (`https://sourcify.dev/server/v2/contract/<chain>/<address>?fields=sources,compilation`), which
   returns a full match only when the source compiles to the deployed bytecode.
5. Diff the verified source against the repository at a pinned commit.

Step 3 is the one that matters and the one Mission 01 skipped.

## 1. `VotingV2` — Ethereum mainnet (chain 1)

- Address: `0x004395edb43EFca9885CEdad51EC9fAf93Bd34ac` (manifest entry `VotingV2`).
- Runtime: **22,904 bytes**, `sha256 d0c61ce0a8da85c3a94c3323f7662f4294bdcf37721f844685f5ed6471ad2cb8`.
- EIP-1967 implementation slot: `0x0` — **not a proxy**. The code is immutable at this address.
- Verified source: `VotingV2`, `contracts/data-verification-mechanism/implementation/VotingV2.sol`,
  solc `0.8.16+commit.07a7930e`, optimizer 200 runs.
- Verified source `sha256 154377b8e445301888b17b888112645daf9a7acd1d9e356b6940cdb5d642f337`
  (59,632 B) is **identical** to `packages/core/contracts/data-verification-mechanism/implementation/VotingV2.sol`
  at `protocol` master (same hash, zero-line diff).

Consequence: a defect in this file is a defect in production, and a fix in master has *not* been
deployed. This is the strongest deployment statement in the mission.

## 2. `PolymarketOOReporter` — Polygon (chain 137)

- Proxy: `0x53703Dd6129d723066b6362510E5aE2fECd48218`, runtime **163 bytes** (ERC-1967 proxy).
- Implementation slot: `0x7064116a719f4e2dc7ef92d54a52cd3076c43ca4`. Admin slot: empty.
- Implementation runtime: **14,370 bytes**,
  `sha256 babf62540d998a44a9ca1cfaa2b92b365a819291d10b2d0d68d387cb8454702d`.
- Verified source: `PolymarketOOReporter`, solc `0.8.30+commit.73712a01`, **viaIR true**,
  optimizer runs **1**, evmVersion `prague`, 25 sources.
- Identity: all six project files (`OOReporter.sol`, `PolymarketOOReporter.sol`, four interfaces)
  are **byte-identical** to `managed-oracle` @ `24a5930ba82bb9a91fb3251d8d7ff243b5d95a7a`.

Live configuration (read from the proxy):

| getter | value |
|---|---|
| `owner()` | `0x6ee4d971142afadea1828445124d6137080b4146` (contract, 171 B of code) |
| `pendingOwner()` | `0x0` (no transfer pending) |
| `optimisticOracle()` | `0x2C0367a9DB231dDeBd88a94b4f6461a6e47C58B1` |
| `rewardCurrency()` | `0x2791Bca1f2de4661ED88A30C99A7a9449Aa84174` (USDC.e) |
| `defaultRerequestBudget()` | `5` |
| `automaticRerequestsEnabled()` | `true` |

## 3. `ManagedOptimisticOracleV2` — Polygon (chain 137)

- Proxy: `0x2C0367a9DB231dDeBd88a94b4f6461a6e47C58B1` (initialized by the documented init
  calldata: defaultLiveness 7200, finder `0x09aea4b2…`, requester whitelist `0x0f79d003…`,
  default proposer whitelist `0x9f35885c…`, USDC.e bond range 100–100,000).
- **Implementation slot: `0x8c7556a42135f6a74d096d5992b33d5ebe0a5f76`** — runtime **24,524 bytes**,
  `sha256 a494793c211db62e66e70924dede4f001f3fa6f18cb512e292065727d44c8b74`.
- Verified source: `ManagedOptimisticOracleV2`, solc 0.8.30, viaIR true, runs 1, 50 sources, and
  it is **byte-identical to `managed-oracle` master** (`src/optimistic-oracle-v2/implementation/ManagedOptimisticOracleV2.sol`).

### 3.1 The published address is stale (C-1)

`managed-oracle/script/README.md` says:

> Based on the latest deployment:
> - Implementation: `0x3555e39a1264f5f8febc129ebbb909f3ea299936`
> - Proxy: `0x2c0367a9db231ddebd88a94b4f6461a6e47c58b1`

`0x3555e39a…` does exist (23,148 bytes) and is verified as an **older, pre-V2**
`ManagedOptimisticOracleV2`, but the proxy no longer delegates to it. The pre-V2 source differs
from master by 543 diff lines (`evidence/ManagedOOv2.preV2_vs_master.diff`), and the differences
are security-relevant:

| pre-V2 (`0x3555e39a…`) | live V2 (`0x8c7556a4…`) |
|---|---|
| `settle()` permissionless | `settle()` requires `RESOLVER_ROLE` |
| no resolver roles | `RESOLVER_ROLE` / `RESOLVER_ADMIN_ROLE`, `initializeV2` reinitializer |
| `minimumLiveness` | `minimumDisputeWindow` (≥ 5 minutes), `setDefaultLiveness` |
| no request-rules history | `requestRulesUpdates` + `updateRequestRules` (whitelisted requesters) |
| no manager reward updates | `requestManagerSetReward` |
| `CustomBond.isSet` flag | amount `!= 0` (zero-bond impossible) |

This is why the implementation slot must be read rather than trusted: a review of the README's
address would have concluded that settlement is permissionless and that the reporter's
`updateRequestRules`/`claimDeferredPayout` calls revert — three false findings.

### 3.2 Live configuration

| getter | value |
|---|---|
| `defaultLiveness()` | `7200` |
| `minimumDisputeWindow()` | present and non-zero (proves V2) |
| `minimumLiveness()` | **reverts** (pre-V2 getter, correctly absent) |
| `requesterWhitelist()` | `0x0f79d0039956d58a7d5d006a6dd64a35616aa2c6` |
| `defaultProposerWhitelist()` | `0x9f35885ce8f67a942d7b2f4fbf937987da08c463` |

## 4. Reproduce

```bash
# runtime bytecode + hash
cast code 0x004395edb43EFca9885CEdad51EC9fAf93Bd34ac --rpc-url https://ethereum-rpc.publicnode.com | wc -c
cast code 0x53703Dd6129d723066b6362510E5aE2fECd48218 --rpc-url https://polygon-bor-rpc.publicnode.com

# implementation slots
cast storage 0x53703Dd6129d723066b6362510E5aE2fECd48218 \
  0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc \
  --rpc-url https://polygon-bor-rpc.publicnode.com
cast storage 0x2C0367a9DB231dDeBd88a94b4f6461a6e47C58B1 \
  0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc \
  --rpc-url https://polygon-bor-rpc.publicnode.com

# verified source of the live implementation
curl -s "https://sourcify.dev/server/v2/contract/137/0x8c7556a42135f6a74d096d5992b33d5ebe0a5f76?fields=sources,compilation" | jq -r '.sources["src/optimistic-oracle-v2/implementation/ManagedOptimisticOracleV2.sol"].content' > live.sol
diff live.sol <(curl -s https://raw.githubusercontent.com/UMAprotocol/managed-oracle/24a5930ba82bb9a91fb3251d8d7ff243b5d95a7a/src/optimistic-oracle-v2/implementation/ManagedOptimisticOracleV2.sol)
```

## 5. What is *not* verified

- The runtime bytecode was not recompiled from source in this mission. Identity rests on Sourcify's
  full match (which is itself a compile-and-compare) plus the source diff against the pinned
  repository. Mission 01 established the stricter standard for a target that mattered; here the
  source diff is dispositive because the finding is "no reachable path", not "this byte differs".
- `VotingV2` was not exercised against a fork. Its permissionless surface is read-only analysis.
