# MISSION 02 — Test results

## 1. Environment

| component | version | provenance |
|---|---|---|
| Foundry (`forge`, `cast`) | **1.10.0**, commit `083e22994195d6a7e3ad3104d0b57f478c9b9062` | official release tarball, `sha256 90729233bd9a683b872783ae2e3217fb56876fa2a3c37185f13e39dca8525041` verified before extraction |
| Solc | 0.8.30 | downloaded by Foundry; matches the deployed implementations |
| Chain state | Polygon **block 97,702,628** | public RPC `https://polygon-bor-rpc.publicnode.com`; no API key, no paid service |
| Python | 3.13.15 | repo suite |

## 2. The suite

`poc/test/GateVerification.t.sol` (also at `harnesses/managed-oracle-m2/test/GateVerification.t.sol`)
runs against a fork of live Polygon state. It asserts production facts only: that an unprivileged
caller is refused by a *specific* error, and that the deployed implementation is the one the sources
claim. Nothing is written on-chain.

| test | asserts | result |
|---|---|---|
| `test_reporterIsInitializedAndOwned` | owner non-zero and a contract; oracle and reward currency bound as documented | PASS |
| `test_liveOracleIsTheV2Implementation` | `defaultLiveness == 7200`; `minimumDisputeWindow` answers; the pre-V2 `minimumLiveness` getter is gone | PASS |
| `test_bothWhitelistsAreConfigured` | requester and proposer whitelists are set | PASS |
| `test_attackerCannotRegisterRequest` | `CallerNotRequester()` | PASS |
| `test_attackerCannotInitializeRequest` | `CallerNotOracleInitializer()` | PASS |
| `test_attackerCannotForgeOracleCallback` | `CallerNotOptimisticOracle()` | PASS |
| `test_attackerCannotWithdrawOrSweep` | `OwnableUnauthorizedAccount(attacker)` on both money exits | PASS |
| `test_attackerCannotSettle` | `AccessControlUnauthorizedAccount(attacker, RESOLVER_ROLE)` | PASS |
| `test_attackerCannotPropose` | `ProposerNotWhitelisted()` | PASS |
| `test_liveOracleExposesV2RequestRulesApi` | `updateRequestRules` answers with `RequesterNotWhitelisted()` — proves the V2 API is live | PASS |
| `test_valueAtStakeIsReal` | the oracle and the reporter both hold USDC.e | PASS |

## 3. Output

```
$ forge --version
forge Version: 1.10.0

$ forge test
Ran 11 tests for test/GateVerification.t.sol:GateVerification
[PASS] test_attackerCannotForgeOracleCallback() (gas: 36885)
[PASS] test_attackerCannotInitializeRequest() (gas: 35975)
[PASS] test_attackerCannotPropose() (gas: 56671)
[PASS] test_attackerCannotRegisterRequest() (gas: 37448)
[PASS] test_attackerCannotSettle() (gas: 43418)
[PASS] test_attackerCannotWithdrawOrSweep() (gas: 67383)
[PASS] test_bothWhitelistsAreConfigured() (gas: 22204)
[PASS] test_liveOracleExposesV2RequestRulesApi() (gas: 51301)
[PASS] test_liveOracleIsTheV2Implementation() (gas: 36223)
[PASS] test_reporterIsInitializedAndOwned() (gas: 35582)
[PASS] test_valueAtStakeIsReal() (gas: 21864)
Suite result: ok. 11 passed; 0 failed; 0 skipped; finished in 310.36ms
```

Full output: `evidence/forge_test_output.txt`.

## 4. How to re-run

```bash
cd harnesses/managed-oracle-m2
export PATH="$PATH:$HOME/.foundry/bin"
forge test                       # uses the pinned block and the public RPC
FORK_BLOCK=98000000 POLYGON_RPC=https://polygon-rpc.com forge test   # later state / other RPC
```

The harness has one dependency (`forge-std`, cloned into `lib/`) and no network calls other than the RPC fork.

## 5. What these tests do **not** prove

- They do not prove the absence of a bug; they prove that the gates asserted above hold at one
  block.
- They do not exercise `VotingV2`. That contract was reviewed by reading its deployed source; no
  fork harness was built for it.
- They do not exercise `SignedProposer` (not deployed).

## 6. Repository suite

The BLACKHEART Python suite is unrelated to the UMA targets but was run because the repository's
own rules require it before reporting done.

```
$ python3 -m pytest tests/ -q
........................................................................ [ 97%]
.................................................s.s.....s               [100%]
PYTEST_EXIT=0
```

**Exit 0 — no failures, no errors.** Full output: `evidence/pytest_output.txt`.

One intermediate run did fail: `tests/test_bounty_gate.py::test_the_archive_checksums_still_verify`,
because this mission appended a section to the checksummed Mission 01
`findings/informational-recovery/CANDIDATE_REGISTER.md`. The append was reverted rather than the
checksums rewritten — the Mission 01 archive must stay byte-identical — and this mission's
dispositions live in `MISSION02_FINAL_BOUNTY_GATE.md` and this directory's `README.md` instead.
`tests/test_bounty_gate.py` then passed in full (67 tests).
