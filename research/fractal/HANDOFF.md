# Handoff — Fractal Bitcoin, FRACTAL-06

Written 2026-11-28 to make this engagement recoverable without the live session.
Everything below is in this directory; nothing depends on `/tmp` or a running
process.

## State

- **Submitted.** FRACTAL-06 was sent by the operator to `security@fractalbitcoin.io`
  (private channel only — no GitHub/X/Telegram). Contents:
  `SUBMISSION_FRACTAL-06_email.txt`.
- **Target untouched.** `fractal-bitcoin/stake-indexer` at
  `f7f7c30f7e1dfdaa054cf83228c5e371614b2468` is pristine: the demonstration patch
  was applied, tested and reverted (`git status` clean). Nothing committed, pushed
  or PR'd against the target.
- **No mainnet action.** No transaction, inscription, stake, claim or `/tx/push`.
  Only read-only GETs against public endpoints.
- **Awaiting** the vendor's response. No follow-up owed unless they reply.

## The finding, in one paragraph

FIP-101 index mining pays indexers for proving they produced a block, but the
proof is `sha256(lower(indexer_id) + ":" + lower(block_hash) + ":" +
lower(state_hash))` — all public data, with `indexer_id` chosen by the prover
(`internal/component/pg/stake_proofs.go:341`). The node does verify cold-authorised
production (`src/validation.cpp:1963-2003`); the reward engine never reads that
proof. So every registered indexer holding a valid proof for a height is credited,
and the block reward is split across them by stake. Live ledger at height 2,333,524:
31 indexers, 2,674,162.67 FB allocated against 12,659,717.11 FB staked, an average
of ~3.35 indexers holding proofs for the same block. Severity: High.

## Artefacts

| File | What it is |
|---|---|
| `SUBMISSION_FRACTAL-06_email.txt` | The email as sent. Fill-in fields are researcher name/contact/PGP. |
| `FRACTAL-06-report.pdf` | 5 pages. Defect, reproduction, live evidence, impact, fix, conduct; App A PoC, B queries and aggregates, C fix + before/after output. |
| `FRACTAL-06_report.html` | Source of the PDF. Re-render with `chromium --headless --no-sandbox --no-pdf-header-footer --print-to-pdf=FRACTAL-06-report.pdf file://$PWD/FRACTAL-06_report.html`. |
| `FRACTAL-06-fix.patch` | Applies to `f7f7c30` with `git apply`. Adds a producer binding to `resolveStakeProofValidity`; unknown producer fails closed. |
| `FRACTAL-06-regression_test.go` | Fails before the patch, passes after: only the producer is paid. |
| `FRACTAL-06-verification.md` | Before/after logs, apply instructions, remaining caller obligation. |
| `SUBMISSION_FRACTAL-06.md` | Earlier long-form draft (superseded by the PDF + email). |
| `MISSION_REPORT.md` | Full mission record. §10 is FRACTAL-06; §11 lists every lead closed in round 5. |
| `records/FRACTAL-06.gate.json` | Policy-gate outcome (`B_POTENTIALLY_PAYABLE`, one blocker: independent reproduction). |
| `poc/` | Surviving probe material. |

## Reproduce

```sh
git clone https://github.com/fractal-bitcoin/stake-indexer && cd stake-indexer
git checkout f7f7c30f7e1dfdaa054cf83228c5e371614b2468
# extract the Go listing from FRACTAL-06_report.html (pre.listing) to
#   internal/component/pg/zz_report_test.go, or use the listing in the PDF App A
go test ./internal/component/pg/ -run TestProofOfProductionRequiresNoKey -v
#   -> accepted indexer=2999999:7 (forged, no key) and the producer, both valid
git apply FRACTAL-06-fix.patch
cp FRACTAL-06-regression_test.go internal/component/pg/zz_fix_regression_test.go
go test ./internal/component/pg/ -run TestProofOfProductionRequires -v
#   -> only the producer is paid; unknown producer errors out
```

Live evidence, read-only:

```sh
curl -s https://index-staking.fractalbitcoin.io/api/indexers/by-id/1761438:1
curl -s 'https://index-staking.fractalbitcoin.io/api/indexers/1761438%3A1/proofs?start=0&limit=5'
```

## Closed — do not re-open without new evidence

Recorded with file:line in `MISSION_REPORT.md` §11.

- **F2 refuted.** `IsIndexer()` is a version + chain-id flag, not an authorization.
  `CheckProofOfWork` enforces proof presence, `blockTime <= nAuthTimestamp`, cursor
  in range, PoW over `H(hotPubKey || header)`, cold Schnorr against
  `params.indexerParams.coldPubKey`, hot Schnorr over the block hash. A forged
  inscription cannot produce an indexer block.
- Stake weight is the stake address's ledger balance, not the inscription amount
  (`state_bindings.go:83`).
- `DeriveStakeAddress` uses the BIP-341 NUMS internal key, so a binding requires
  spending control (`stake_address.go:113`, `handler_fastpath.go:120`).
- Commission cap enforced at register and update; legacy claim fix keyed by txid;
  campaign replace scoped by height + reward type; rewards gated on version
  `0x2026_1xxx` and a non-zero coinbase.

## Open, and out of bounds

The closed profile endpoint sends a signed `sign_message` **and** the URL fields in
the JSON body. If the server verifies the signature over the message but writes the
body's `official_url`, anyone holding a publicly visible signature could rewrite an
indexer's official links — phishing-grade. Proving it needs a funded indexer id or a
write against a third party. **Untested; not a finding.** Do not report it as one.

## Delivery rules learned here

Binding for any future submission, mirrored in `.openhands/memory/MEMORY.md`.

1. Every number is pasted from one script run in final units and re-derived from the
   raw JSON before the document is final. A 10× error (185,428 vs 1,854,288 FB)
   reached a vendor-facing table in this session.
2. Never include a derived estimate whose constant is unverified (halving height,
   price). Verify from chain data or omit.
3. A lead is proven or explicitly closed before it enters a report; read the decisive
   file first.
4. Paginated artefacts are rasterised and inspected before "done": fixed-element
   overlap, code width vs block width, widows, pages under half full.
5. Conduct claims ("no writes were made") go in only after testing has finished.
6. Counts stay separate and honest: confirmed / unconfirmed / lead.
