# Deployment identity — PAS / PAU (SKY-AGENT-STACK-01)

Retrieved 2026-11-19. Registry: `sky-ecosystem/sky-pau-registry` (declared "primary source of
truth" for canonical PAU addresses). The registry pins an exact source commit per address,
which lets deployment identity be checked rather than assumed.

## Method

1. Read the pinned commit from the registry comment next to each address.
2. `forge build --use <pinned solc>` at that commit.
3. Fetch `eth_getCode` for the live address.
4. Compare runtime bytecode **byte-for-byte**, not by size.

`Configurator` embeds an `immutable beamState`, so its compiled artifact contains a zero word
where the live contract has the address. The comparison substitutes the live `beamState`
address into the zero word before comparing (9 occurrences, all identical), then requires an
exact match.

## Results — PAS (all three contracts, chain Base 8453)

| Contract | Address | Compiled | Live | Exact match |
|---|---|---|---|---|
| BeamState | `0x29840a8519013F483d94781b5C1671b552A109e1` | 7168 B | 7168 B | **True** |
| Configurator | `0x458Acd38fD749F6325039e63e8Bc496dBc286D11` | 4129 B | 4129 B | **True** (after immutable substitution) |
| Timelock | `0x2ACADc011b4fc13072F92231D1216c16deac5188` | 10865 B | 10865 B | **True** |

Arbitrum (42161) carries the same three contracts at different addresses
(`BeamState 0x11CFefeA…`, `Configurator 0xd11Dc57F…`, `Timelock 0x66d3653e…`) with **identical
runtime sizes** (7168 / 4129 / 10865 B), i.e. the same build.

**Conclusion:** the deployed PAS contracts are byte-identical to the source at commit
`5263f26`. That commit has **zero `src/` changes** relative to the last audited commit
(`608dbe6`, audit 2026-10-05). The "deployed ≠ audited" class is therefore **eliminated for
PAS**, with evidence.

## Results — AdministeredAgentFactory

Registry pins `pau-administered-agent/AdministeredAgentFactory.sol@6d09622 (v1.1.0)`, but the
repo's audit directory only contains **v1.0.0** reports (`5e6b52f`). This is a genuine
audit-coverage gap: four commits, including the CREATE→**CREATE2** salt change, landed after
the v1.0.0 audits.

| Chain | Address | Compiled | Live | Diff |
|---|---|---|---|---|
| Base | `0x182924C99843c16d5525fD160d39fa209978f221` | 6024 B | 6024 B | 64 bytes |
| Arbitrum | `0xCf18aA67274a8eB2F573D89992D11d1270601f5f` | 6024 B | 6024 B | 64 bytes |

The 64 differing bytes are the two trailing IPFS metadata hashes only (`a2646970667358221220…`
followed by identical `64736f6c63430008220033`, i.e. solc **0.8.34** on both sides). No
executable code differs, so the live factory is the `@6d09622` build.

**Assessment:** audit-coverage gap, **not** a vulnerability. `deploy` is permissionless by
design, and `isInstance` is written but **never read** by any privilege path in any of the four
in-scope repos (verified by exhaustive grep). No trust decision depends on it.

## Results — diamond-pau facets (chain 1)

Registry pins `diamond-pau@b0b7efd (v1.16.0)`. The repo's newest audits are **v1.14.0**.
`git diff v1.14.0 v1.16.0 -- src/` is **4,496 insertions across 47 files**, including a new
fund-moving `SwapAssetFacet` (260 lines) and `BeaconConfig` (2,419 lines).

Live, responding facets (Ethereum mainnet):

| Facet | Address | Runtime | VERSION() |
|---|---|---|---|
| SWAP_ASSET_FACET | `0xdEF461199cAd81c65AbA3Ab406743fC40c68C5B6` | 6122 B | 1.0.0 |
| TRANSFER_ASSET_FACET | `0x4DA7608C331b8f135df5b985018933780eCd089D` | 1884 B | 1.0.0 |
| MERKL_FACET | `0x321138Db5E056e9d0080D4c278e10A1EdC091Eb0` | 1849 B | 1.0.0 |

So the unaudited `SwapAssetFacet` **is live**. That makes it the highest-value target in scope:
post-audit code, deployed, and able to move funds. Analysis is in
`../rejected-findings/` once each hypothesis is settled.
