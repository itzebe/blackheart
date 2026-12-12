# RPC resolution and pinned compilers

Two third-party dependencies sit under every live step: a JSON-RPC endpoint and
the Solidity compiler that reproduces a deployment. Both used to be a human's
job. Neither is now.

## The endpoint (`blackheart/rpc.py`, `blackheart rpc`)

The resolver returns only an endpoint it has *seen serve a read*. The order is
fixed and each step is recorded in `RpcResolution.tried`:

1. `--rpc` / `$BLACKHEART_ETH_RPC` — the operator's value, used verbatim. An
   explicit endpoint that does not answer is reported and **not** replaced.
2. a cached endpoint proven usable for the chain, while its entry is fresh
   (`$BLACKHEART_RPC_CACHE`, `$BLACKHEART_RPC_CACHE_TTL`, default 1 h);
3. the curated free public endpoints in `PUBLIC_ENDPOINTS`, probed in parallel
   in listed order (mainnet, Optimism, BSC, Polygon, Base, Arbitrum, Avalanche,
   Sepolia; all keyless HTTPS);
4. the keyless `chainid.network` registry;
5. You.com discovery, the enforced search provider.

### Why the health check is deep

`eth_chainId` alone is not health. A keyless registry entry answered the chain id
and then returned `-32046 Cannot fulfill request` for `eth_blockNumber`, so every
`eth_getCode` read failed and `deployment check` reported `UNKNOWN`. The probe now
requires the chain id **and** a latest block with a number and hash **and** a
parseable `eth_getBalance` read, so that node is rejected before a caller sees it.

`blackheart rpc --all` is the diagnostic: it probes every curated and registry
candidate and prints `OK`/`--` per endpoint with the reason. A run with nothing
usable exits 2 and says so — never "clean".

## The compiler (`blackheart/toolchain/solc_install.py`)

Binding a verified deployment to its source requires the compiler the deployment
was built with. A missing version used to stop at `NO_COMPILER`; now the exact
release is fetched from `binaries.soliditylang.org` (the official registry that
`solc-select`/`svm` use), its **SHA-256 verified against the registry's own
manifest**, installed under `~/.blackheart/bin/solc-<version>` and re-checked by
running `--version`. A hash mismatch installs nothing, an unknown version is a
failure, and an unreachable registry is reported — never treated as a successful
build.

`$BLACKHEART_SOLC_INSTALL=off` restores the old hard `NO_COMPILER` behaviour. The
test suite sets it so no test reaches the network; the installer's own tests
inject a fake downloader.

## Evidence

Read-only, against live mainnet at block ~26.6M, with no `--rpc`:

| target | compiler | status |
| --- | --- | --- |
| `0xC02a…6eB48` WETH9 | 0.4.19 (auto-installed) | `LIVE` |
| `0xcA11…CA11` Multicall3 | 0.8.12 (auto-installed) | `LIVE`, `deployment bind` → `BOUND` |

The Multicall3 binding records `source_bound=true`, a metadata-stripped byte
match, an `EQUIVALENT` selector check (16/16 dispatched, none missing) and a
passing native-compiler smoke test, against `mds1/multicall@a1fa064`.

`0x1F98…F984` (Uniswap V3 factory) and proxies such as Aave's Pool
`0x8787…A4E2` stay non-`LIVE`: the first has no verified source in Sourcify, the
second's runtime embeds constructor-time immutables, so a byte comparison without
the constructor arguments cannot bind it. Both are reported as the named negative
they are; neither is rounded up to `LIVE`.
