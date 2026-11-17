# Resupply external-source EVM harness (Mission 13)

Mission 13's external target: **Resupply Finance** — an Ethereum CDP stablecoin
protocol (reUSD) with savings vaults (sreUSD). The target is the *unmodified*
vendored upstream repository, pinned and git-ignored; this harness adds only the
fetch script and the review artefacts under `research/mission13-resupply/`.

## Target (external, pinned)

| | |
|---|---|
| Project | Resupply Finance |
| Repository | `https://github.com/resupplyfi/resupply` |
| Commit | `bd47cb72a1eee6a5e1927f2636fb92acf7dfde3a` (2026-09-15) |
| Nature | live production protocol (CDP lending + sreUSD vaults) |
| Licence | MIT |
| Bounty | `security@resupply.fi` (docs.resupply.finance) — up to $250,000 |
| Bar | demonstrable **loss of funds** or **broken liveness**, with a PoC |

## Result

**No novel, bounty-qualifying vulnerability found.** Every candidate maps to a
public audit finding or an accepted-by-design risk. Full analysis:
`research/mission13-resupply/REPORT.md`.

The one new PoC written here — `RouterSwapperRoundTrip.t.sol` — **disproves** a
suspected `encode`/`decode` lossiness bug (the round-trip is lossless; the open
upstream fix branch is a *gas* rewrite).

## What is external and what is ours

- **External (git-ignored):** `vendor/resupply/` — the upstream tree, re-created by
  `fetch.sh` at the pinned commit.
- **Ours (committed):** `fetch.sh`; the review report, evidence logs and PoC test
  sources under `research/mission13-resupply/`.

## Fetch and run

```bash
export PATH="$PATH:/home/openhands/.foundry/bin"
./fetch.sh                                   # clones vendor/resupply @ pin, npm install

# Mainnet fork (keyless public RPC; see project memory for reachable endpoints)
anvil --fork-url https://eth.drpc.org --fork-block-number 26436900 &
export MAINNET_URL=http://127.0.0.1:8545

cd vendor/resupply
forge test --match-path 'test/e2e/protocol/*.t.sol'   # 80 passed
forge test --match-path 'test/e2e/**'                 # 300 passed / 3 pre-existing fails
```

The new PoC is self-contained (no fork) and can be run after copying it into the
vendored tree:

```bash
cp ../../research/mission13-resupply/evidence/RouterSwapperRoundTrip.t.sol test/unit/
forge test --match-path 'test/unit/RouterSwapperRoundTrip.t.sol'   # 2 passed
```
