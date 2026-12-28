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
5. keyless search discovery over the public providers.

### Why the health check is deep

`eth_chainId` alone is not health. A keyless registry entry answered the chain id
and then returned `-32046 Cannot fulfill request` for `eth_blockNumber`, so every
`eth_getCode` read failed and `deployment check` reported `UNKNOWN`. The probe now
requires the chain id **and** a latest block with a number and hash **and** a
parseable `eth_getBalance` read, so that node is rejected before a caller sees it.

### A fork at a pinned block needs *archive* state

Head liveness is not enough for a fork. `ethereum-rpc.publicnode.com` served
`latest` and then answered a pinned block with
`403 Archive requests require a personal token`, so `anvil --fork-block-number`
died during genesis and the executor reported only `anvil did not become ready`.
The probe now takes `at_block`: it reads `eth_getBlockByNumber(<block>)` **and**
`eth_getBalance(<zero>, <block>)`, and an endpoint that cannot serve them is
rejected for that request while remaining usable for head-only callers.
`resolve_rpc(..., at_block=N)` threads it through every candidate, and
`metamorphic.fork._resolve_rpc(rpc, block)` passes the block the fork will pin.
Measured on this host: publicnode is rejected for block 26622158 and five other
curated endpoints (`eth.drpc.org`, `1rpc.io/eth`, both Tenderly gateways,
`blastapi`) serve it, so the fork starts.

A failed start also reports the child's own words now. anvil's stderr went to
`DEVNULL`, so a refused fork, a bad block and a busy port all looked identical;
the tail of its stderr is part of the `RuntimeError`.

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

### One resolver, or the binding lies

`compile_project` builds a runtime; `compile_sources` recompiles it to check.
They are the two halves of one evidence chain, so they must resolve the same
compiler. They did not: on a host with solc 0.8.26 as the default binary and
0.8.28 installed by solc-select beside a `^0.8.20` pragma, `compile_sources`
took the newest satisfying release while `resolve_compiler_for_tree` took the
default. The two runtimes differed at byte 13 (`5f80fd` vs `5f5ffd`, a codegen
change) and in the CBOR trailer (`00081a` vs `00081c`), and every local
deployment binding reported `MISMATCH` — "the source is not the deployment" when
the truth was "two compilers were used".

The order is now the same in both paths: a **declared pin** (`foundry.toml`,
`solc-select`, `package.json`) first, then the **pragmas** (the highest installed
release that satisfies them), then the default binary. A `compiler="solc"` names
the *tool*, never a binary. Acceptance bar:
`tests/test_ingest_compile.py::test_the_two_compile_paths_agree_on_the_compiler`
(the stripped runtimes are identical and the compiler tag in the CBOR trailer
matches).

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
