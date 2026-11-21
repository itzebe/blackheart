# Informational recovery — revision 2 (engine-assisted re-check)

Date: 2026-11-21 · Branch: `feat/blackheart-ingest-capability`
Supersedes nothing: `findings/informational-recovery/` rev1 is untouched.

## Why a revision 2

Revision 1 was a manual pass. Revision 2 re-runs the same question with the new
`blackheart ingest` engine: a machine-derived attack surface and twelve
category-linked rules over every target whose source is still on disk. The point
is not more prose — it is that every lead below has a source line and a
disposition, and the sweep found a real engine defect (see "What the re-check
fixed").

## Target inventory (Across excluded)

| target | source on disk | ingested | leads | disposition |
|---|---|---|---|---|
| UMA OptimisticOracleV2 + Managed OO | `/tmp/m2/oo_live/src` | yes | 8 | reviewed |
| UMA OOReporter | `/tmp/m2/master_src/src` | yes | 2 | reviewed |
| UMA CTF adapter | `/tmp/uma-ctf-adapter/src` | yes | 4 | reviewed |
| Polymarket NegRisk adapter/operator/vault/WCOL | `/tmp/neg-risk/src` | yes | 4 | reviewed |
| Polymarket CTF exchange | `/tmp/ctf-exchange/src` | yes | 7 | reviewed |
| Polymarket fee module | `/tmp/fee-module/src` | yes | 2 | reviewed |
| UMA VotingV2 | `harnesses/uma-votingv2/vendor` | yes (vendor) | see vendor run | previously falsified |
| ERC-4626 vault accounting | `blackheart/invariants/` models | n/a | n/a | modelled pair exists |
| Hyperliquid | research records only | no | — | source absent; not re-verified |
| FraxNet / Hop v2 / FXB | research records only | no | — | source absent; not re-verified |
| Lido | research records only | no | — | source absent; not re-verified |
| Euler / Aave / Twyne / Resupply | harnesses / research | partial | — | harness-only |
| Merkl / Angle, Aera / Gauntlet | memory + reports | no | — | source absent |
| Fireblocks MPC lib, Atlassian MCP | research | no | — | non-DeFi |
| **Across Protocol** | — | — | — | **EXCLUDED BY MISSION** |

A target whose source is absent cannot be re-verified here, and is marked so
rather than carried forward as if it had been.

## Results

- **30 leads** across six source trees, all dispositioned in `RECHECK.md`.
- **6 medium leads**: all six resolve to a guard the surface scanner cannot see
  (an OZ `initializer` modifier, or a role check inside `grantRole`). None is a
  vulnerability.
- **24 low/info leads**: timestamp comparisons, unbounded loops, self-balance
  reads, unbacked-mint shapes. Each is by-design or unreachable; see `RECHECK.md`.
- **No new payable finding.** That is the result, not a shortfall of effort.

## What the re-check fixed

`OOReporter.initialize` and `OptimisticOracleV2.initialize` were flagged as
unguarded state changers. Both carry OZ's `initializer` modifier, which is access
control (the function runs once). The rule did not recognise it. Fixed in
`blackheart/ingest/flags.py` (`_ONE_SHOT_GUARDS`) and pinned by
`tests/test_ingest.py::test_initializer_modifier_is_recognised_as_a_guard`.
Lead counts fell (uma-oo-live 10 -> 8, uma-master 3 -> 2) with no loss of a real
lead.

## Executable model: where it helps and where it does not

`ingest --synthesize` breaks a deliberately vulnerable bank contract within depth
3 and certifies its guarded twin clean (`tests/test_synthesize.py`). On
`WrappedCollateral` it models **nothing** — every function delegates to
`_mint`/`_burn`/`SafeTransferLib` — and reports `CERTIFIED CLEAN` over an empty
model with the explicit note that nothing was simulated. That clean result is
meaningless, and the tool says so. The synthesizer pays off on self-contained
accounting, not on thin wrappers.

## Honest limitations

- The scanner is lexer-grade; a guard hidden in a callee (`grantRole`) is
  invisible to it. Those leads are marked, not silently dropped.
- Source absent on disk (Hyperliquid, FraxNet/Hop/FXB, Lido, Merkl, Aera) was
  not re-verified and is not claimed.
- A synthesized "clean" result is a bound over the modelled subset, never proof.
