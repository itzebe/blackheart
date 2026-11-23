# V4LEND auction controller — deep dive

Read `src/hook/HookAuctionController.sol` (1094 lines): `bidNext`, `_syncPool` rollover,
`_minNextBid`, `_carryEpoch`, `_materializeEpoch`, `_dripPending`, `_dripActiveEpoch`, `_donate`,
`donateExternal`.

## What holds

- **Bid escrow/refund** — `bidNext` escrows the new bid, credits the previous bidder to pull-refund,
  and verifies the exact transfer in (`balance delta == amount`).
- **Epoch rollover** — one-epoch promotes `next` to `active`; multi-epoch carries *both* to the LPs'
  pending bucket, deliberately consuming a no-show bid (kills the free option; a refund would let a
  permissionless `drip()` decide refund-vs-distribute).
- **Min next bid** — `current * bumpPpm`, saturated at `MAX_BID_AMOUNT` so the cap stays contestable.
- **Drip** — anti-JIT: throttled by `minDripSeconds`, paced by the largest contributing epoch's
  drip (not the aggregate), zero-liquidity parks into pending and advances the clock; `donated`
  tracks exactly, so nothing is counted twice.
- **Donate** — wrapped in a self-call `try/catch`; `donateExternal` verifies `settle() == amount`
  AND the controller's own debit `== amount`, so a fee-on-transfer rolls the whole donation back
  (DonateFailed + back-off) instead of stranding funds.

The code carries `AUDIT-ACCEPTED-CONTROLLER-DRIP-SYNC` (the sync-ordering revert is documented and
atomic) and internal-audit refs. **Post-audit; no new bug.**
