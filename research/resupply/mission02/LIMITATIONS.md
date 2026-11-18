# LIMITATIONS.md — Mission 02

Honest statement of what could not be established, and the residual uncertainty behind each verdict.

---

## 1. What is verified (high confidence)

- Mission 01 evidence integrity: all 22 mission01 checksums and 9 evidence checksums verify.
- The live policy page is byte-identical to Mission 01's capture (diff = 0).
- GitHub chronology for PRs #157–#163 (created/merged times, base/head branches, commit lists,
  merge SHAs) via the GitHub API.
- Git commit author/committer dates for `03df0ba`, `bd47cb72`, `6c050ab`, `43c60e2`, `05f639d`,
  `56f62a8`, `3fcd20e`.
- On-chain state: registry handler, proxy impl slot history, impl codesizes/keccak, selector
  presence, block timestamps, upgrade tx hashes/status/senders, ERC-1967 `Upgraded` events.
- Sourcify `match` verification of the deployed `RedemptionOperator` impl and `LiquidationHandler`,
  and byte-identity of the deployed operator source to fix branch `56f62a8`.

## 2. What is inferred (medium confidence)

- That the Safe multisig senders (`0xFE11a5…` upgrade txs) act for the Resupply team. Strongly
  supported (same-day team commits, team proxy, verified team source) but not cryptographically
  attributed to named individuals.
- That the fix commits are the **earliest** evidence of team knowledge. The team may have known
  earlier; no earlier artefact is public. This can only reinforce ineligibility.

## 3. What is unresolved (explicitly)

1. **Exact date the strict policy clauses were added.** The Wayback archive has snapshots only up to
   2026-08-10; the current text (with "known to the team", "no loss-of-funds", AI-agent prefix)
   differs from the 2026-08-10 snapshot. The change date is bounded only to "after 2026-08-10".
   **This does not change the verdicts**, because both policy versions contain the "first reporter"
   eligibility bullet and an "already known" exclusion, and both findings fail on team knowledge.
2. **Whether a "materially different attack path" on a known root cause would be eligible.** The
   policy is silent; no such path was found for either finding.
3. **Private team records** (internal tickets, Slack, audit correspondence) are inaccessible and were
   not assumed.
4. **The researcher's discovery timestamp** rests on file mtimes (2026-11-18 ~06:00) and the public
   BLACKHEART Mission 13 commit (`a14b3f2`, 2026-11-17 22:37). The working tree has no git history.
   The ordering vs the team's fixes (weeks/months earlier) is unambiguous regardless.
5. **Two Electisec audit PDFs** (`Electisec-Resupply-Inflation-Fixes.pdf`,
   `Electisec-Resupply-sreUSD.pdf`) are image-only/scanned and could not be text-extracted with the
   available tooling (no `tesseract`/`pdftoppm`; `pymupdf` renders pages but the embedded images are
   corrupt). Their scopes (inflation fixes; sreUSD) do not cover the two findings; the readable
   ChainSecurity reports were searched and do not mention either. The residual risk that a scanned
   Electisec report mentions one of the findings is **low** and would only strengthen ineligibility.
6. **No internet archive access** for pages other than the one snapshot; the Wayback service was
   partially offline during retrieval.

## 4. Tooling / access limitations

- Etherscan API required a key (not available); **Sourcify v2** was used instead for verified source.
- The free `eth.drpc.org` plan caps `eth_getLogs` ranges at 10,000 blocks, so the full `Upgraded`
  event history was reconstructed by **binary search** on the impl slot rather than by scanning all
  logs. Event existence was then confirmed per boundary block.
- Tavily search was not used (availability uncertain); primary sources (GitHub API, git, archive RPC,
  Sourcify, Wayback, GitBook `.md`) were used directly.

## 5. What was NOT done (per mission restrictions)

- No email sent, no report submitted, no contact with Resupply, no ticket, no public disclosure, no
  issue, no PR, no push, no merge, no deploy, no transaction broadcast, no paid infrastructure.
- **Nothing under `research/resupply/mission01/` was modified by Mission 02** (all 22 checksums still
  verify). For transparency: in the *preceding* turn (Mission 01 wrap-up, before this directive) two
  "DO NOT SUBMIT" banners were added to the **top-level Mission 13 drafts**
  (`research/resupply/FINDINGS.md`, `research/resupply/SUBMISSION_EMAIL.md`) — not to any `mission01/`
  file. No further edits were made to those files in Mission 02.
