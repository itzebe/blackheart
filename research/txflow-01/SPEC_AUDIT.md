# TXFLOW-01 — core specification audit

TxFlow's core is closed-source; its docs publish a full normative spec. The bounty explicitly
covers "incorrect order matching, incorrect liquidation or settlement, state divergence, logical
errors in TxFlow Core", so a design flaw in the spec is in scope. Read `docs.txflow.com`'s
`llms-full.txt` (692 KB): Consensus & Execution, Matching Engine, Clearing & Settlement, Margin
System, Risk Engine, Oracle, Channels, TIP 2 (Perpetuals), TIP 3 (Outcome Markets).

## What is coherent

- **Deterministic execution** — single-threaded state machine, consensus timestamp as the only
  clock, oracle updates applied first in the block, so every node replays identically.
- **Matching** — price–time priority; self-trade prevention cancels the *resting* order (the
  incoming order continues), so it cannot be used to cancel another user's order.
- **Margin** — cross/isolated ratios, tiered MMR, liquidation strictly below 1.0; cross numerator
  is balance + cross uPnL (isolated margin deliberately excluded) — conservative, not a flaw.
- **Liquidation** — decision -> cancel -> takeover at bankruptcy price -> reduce-only IOC disposal
  -> ADL -> settlement; surplus to liquidation fee, shortfall to bankruptcy loss. Standard.
- **Outcome settlement** — `settlement_fraction` in {0, 0.5, 1}; a resolved market cannot be
  settled again; proceeds credited automatically ("nothing to claim") so there is no double-claim
  surface; split/merge are a single signed batch, each item independent.

## The one ambiguity examined

TIP 3 says split "open[s] a long (YES) leg and a short (NO) leg". Taken literally as a *short*
NO, a complete set would profit on both legs as YES -> 1 (a free-money arbitrage that would drain
the protocol instantly). Since "NO redeems at 1 - fraction", the NO leg is economically a *long
NO share*; the "short" wording is loose, and the accounting then balances to break-even (sell YES
at 1.0 realises +0.5·sz; NO settles to 0 realises -0.5·sz; margin released). So this is a wording
ambiguity, **not** a finding — and the implementation is closed-source, so a spec audit cannot
prove which one it does.

## Verdict

The specification is coherent; **no clear design flaw**. A specification audit cannot prove the
closed-source implementation matches it. TXFLOW-01 is a documented negative.
