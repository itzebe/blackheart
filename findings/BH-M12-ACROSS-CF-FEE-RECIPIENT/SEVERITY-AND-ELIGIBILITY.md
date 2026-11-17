# Mission 12 — Severity & bounty eligibility

## Severity, judged honestly

| Dimension | Assessment |
|---|---|
| Exploitable by an unprivileged actor? | **Yes** — any EOA, no role/key/trusted-peer position. |
| Proven live? | **Yes** — mainnet-fork PoC steals a real 0.0916 USDC fee; all four leaves deployed and matched to HEAD. |
| Funds at risk per event | **The execution fee only** — 0.048–2.32 USDC observed (lifetime total ~12.47 USDC). |
| User principal at risk | **No** — the withdrawal path forces the Merkle-committed `user`. |
| Preconditions | A signed payload visible before inclusion; the fee must be nonzero. |
| Realised exploitation | **None observed** on-chain. |

**Internal severity: Low** (economic impact in cents–dollars; no principal loss; no realised
exploitation). It would be *Medium* only if the backend routinely publishes signatures with
materially larger nonzero fees, which the on-chain data does not support.

## Bounty eligibility

Across's bounty (docs.rigoblock.com is RigoBlock's; Across's own programme is at
docs.across.to / bugs@across.to) pays for novel, previously-unreported vulnerabilities. This
finding's root cause — *"the executionFee … is transferred to executionFeeRecipient, which is
supplied by the relayer in submitterData and not signed over"* — is **explicitly present in the
OpenZeppelin audit** of the counterfactual deposit flow (finding `d8784b08…`, medium, status
*acknowledged*). Across acknowledged it and declined to change the design.

Therefore:

- **As a "fee recipient not bound" finding: not eligible** — it duplicates a known, acknowledged
  audit issue.
- **Possibly arguable:** the *third-party front-run* framing (OZ frames it as the relayer choosing a
  leaf) and the extension to **all four** leaves rather than SpokePool alone. This is a genuine
  delta, but it shares the root cause and the fix, so a triager applying duplicate rules would very
  likely fold it in. Expected value of a submission is low.
- **Capped by programme rules:** even if accepted as a fresh *Low/Medium*, the payout is small, and
  the "10% of TVL at risk" cap is not the binding constraint — the *fee* is.

## Recommendation

**Do not submit as a standalone vulnerability.** If anything is sent, it should be a short
responsible-disclosure note framed as: *"this is a known acknowledged issue; here is a live PoC and
a suggested hardening (bind the recipient), should you wish to revisit it"* — explicitly
acknowledging the prior audit so as not to appear to re-report a known item. Submission is **not
authorized** in this session regardless.

## What would make it a stronger finding

1. Evidence that the off-chain signer issues signatures with a *recipient field the user expects*
   (i.e. the fee is meant for a specific relayer), making substitution a real loss of an intended
   payment rather than a relayer-vs-relayer race.
2. A signature observed in the mempool before inclusion (proving the practical front-run window).
3. A materially larger fee regime than the observed 0.048–2.32 USDC.
