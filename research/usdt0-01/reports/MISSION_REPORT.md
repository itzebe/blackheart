# USDT0-01 — mission report

**Target:** USDT0 (Everdawn Labs) — Immunefi, **free to submit**, $6,000,000 ceiling,
47 assets across 20+ chains, `primacy_of_impact` on Smart Contract → Critical → Direct theft.
**Date:** 2026-11-20.
**Verdict: NO QUALIFYING FINDING.**

---

## 1. Eligibility gate (checked before spending effort)

| Check | Result |
|---|---|
| `isPayToSubmit` | **false** |
| `payToSubmitFeeUsdc` | `null` |
| Program active | yes (scope retrieved 2026-11-20) |
| KYC | **required to receive a reward** (passport, proof of address, OFAC screening) |

KYC gates *payment*, not *submission*. Research costs nothing; the KYC decision only arises if a
payable finding exists. That satisfies the standing "free to submit" directive.

## 2. Architecture established

```
Ethereum (lock side)                Destination chains (mint side)
─────────────────────               ──────────────────────────────
USDT (0xdAC1…1EC7)
   └─ OAdapterUpgradeable           USDT0 token (TetherTokenOFTExtension)
      proxy 0x6c96de…1dee   ←LZ→      └─ OApp / OFT peer per chain
      impl  0xcd979b…79a4                (mint/burn via crosschainMint/Burn)
      locks 3,682,368,748.68 USDT
```

- **Lock side:** `OAdapterUpgradeable` = LayerZero `OFTAdapterUpgradeable` + a thin
  `initialize` wrapper. Holds **3.68 billion USDT** — real value, not a testnet.
- **Mint side:** `TetherTokenOFTExtension` (Everdawn's own code, Apache-2.0, author Will Norden),
  which extends `TetherTokenV2` and adds ERC-7802 `crosschainMint`/`crosschainBurn` gated on
  `oftContract`.
- Both sides are **TransparentUpgradeableProxy** — logic is in the implementation, and the
  implementation is what was reviewed.

## 3. Coverage and evidence

| Component | Method | Result |
|---|---|---|
| `OAdapterUpgradeable` (ETH) | verified source read + live config | stock LayerZero |
| `TetherTokenOFTExtension` | verified source read | custom but small |
| `EIP3009` / `TetherTokenV2` | verified source read | Circle reference impl |
| Peer mesh | 28 EIDs probed on both ETH adapters | 19 peers / 0 peers |
| Decimals mesh | 4 chains probed | 6/6/rate-1 uniform |
| `oftContract` wiring | 6 chains probed | all match peer |
| EIP-712 domain | recomputed vs on-chain, 2 chains | **match** |
| Prior audits | 103 PDFs inventoried | see §5 |

## 4. Hypotheses tested

Eight hypotheses, all closed. Full register with citations: `hypotheses/HYPOTHESES.md`.

| ID | Hypothesis | Outcome |
|---|---|---|
| H-01 | Two ETH adapters break "one per mesh" | CLOSED-NO — separate meshes, IOTA has 0 peers |
| H-02 | Stale IOTA impl missing a fix | CLOSED-NO — OZ library drift only |
| H-03 | `updateNameAndSymbol` desyncs domain separator | CLOSED-SAFE — separator matches live name |
| H-04 | Decimal mismatch mints excess | CLOSED-SAFE — uniform 6/6/1 |
| H-05 | `oftContract` misconfigured → free mint | CLOSED-SAFE — matches peer on 6 chains |
| H-06 | EIP-3009 replay / wrong binding | CLOSED-SAFE — all fields bound, nonce single-use |
| H-07 | Token extension storage layout | CLOSED-SAFE (observable); upgrade history unprovable |
| H-08 | No rate limiter → mesh-wide drain | CLOSED-NO — privileged key required, known & accepted |

The two strongest leads were H-01 (a real invariant violation on paper — two adapters locking the
same asset) and H-03 (a real auditor finding that might have regressed). Both were killed by
live evidence rather than by argument: peer enumeration proved the meshes are disjoint, and
recomputing the domain separator proved the fix holds.

## 5. Prior work (known-issues register)

103 audit PDFs across Certora, ChainSecurity, Guardian, OpenZeppelin, OtterSec, Paladin, TonTech,
Zellic. Core OFT audits reviewed:

- **ChainSecurity** (14 Jan 2025) — 0 Critical / 0 High / 0 Medium / **2 Low**. CS-USDT0-003 is
  the name/domain-separator issue, addressed above. Note 7.1 is the rate-limiter observation.
- **OpenZeppelin** `USDT0_Audit.pdf` — informational only (N-01 … N-15, style/doc findings).
- **Paladin** (10 Jan 2025) — 2 High / 2 Medium, in the initial OFT design.

This is a heavily-audited target. That lowers the prior on a novel critical but does not remove
the value of checking deployment configuration, which audits structurally do not cover.

## 6. Honest limitations

- **No external engine ran.** `strix` and `pentagi` are missing; `shannon` is installed but has no
  model-provider key. Verified with `blackheart engines verify`. This mission is manual review
  plus live probing only.
- **No PoC was written**, because no candidate survived to the point of needing one. Nothing here
  is a simulated result presented as real.
- **No public source repository.** `Everdawn-Labs` publishes only audit reports and devtools, so
  review was done against verified deployed bytecode. That is stronger evidence for "what is
  running" but means the upgrade history and deploy scripts could not be audited.
- **Polygon and several long-tail chains were unreachable** during probing (RPC errors/timeouts).
  Coverage is therefore Ethereum, Arbitrum, Optimism, Unichain, Mantle, Berachain, Sei, not the
  full 47-asset list.
- **H-07 (storage layout)** can only be closed against observable state; without the upgrade
  history a subtle layout bug cannot be fully excluded.

## 7. Assessment

The LayerZero OFT template is stock and the custom Everdawn layer is small and correctly wired.
The single genuinely interesting structural observation — two Ethereum adapters wrapping the same
USDT, against LayerZero's explicit "only one per mesh" warning — resolves cleanly: they are
disjoint meshes, and the second one is inert.

If this program is re-opened, the productive direction is **`Adapter-IOTA`**, which holds
$965,864 of stranded USDT with zero peers. That is a configuration problem, not currently an
exploit, but it is the least-exercised code path in the deployment and would become live the
moment IOTA bridging is wired.

**Not reportable as-is.** Stranded funds by misconfiguration are not "direct theft of funds", and
the program pays Critical only for direct theft under primacy of impact.
