# Workstream A — Official Resupply Bounty Policy & Eligibility

Captured 2026-11-17 from the official documentation. Primary source:
`https://docs.resupply.finance/faq/bug-bounties` (Markdown mirror:
`https://docs.resupply.finance/faq/bug-bounties.md`). Verbatim copy saved at
`evidence/bounty_policy_page.md`.

## Program operator and submission channel

- **Operator:** Resupply team, self-hosted. No Immunefi listing exists
  (`https://immunefi.com/bug-bounty/resupply/` → HTTP 404).
- **Channel:** `security@resupply.fi` (email only).

## Verbatim policy (as published)

> **Scope:** Issues which can lead to substantial loss of money, critical bugs like a broken
> liveliness condition or irreversible loss of funds.

> **Disclosure policy:**
> * Let us know as soon as possible upon discovery of a potential security issue.
> * Provide us a reasonable amount of time to resolve the issue before any disclosure **to the
>   public or a third-party.**

> **Exclusions:**
> * Already known vulnerabilities (no complete public list is publicly maintained — absence
>   from docs does not mean unknown to the team).
> * Vulnerabilities in front-end code not leading to smart contract vulnerabilities.

> **Submission requirements:**
> * One email per batch. Send all of your findings in a single email.
> * AI agents must identify themselves. … the subject line must be prefixed with your role,
>   model, and harness, in this format: `[Agent][GPT 6.1 Sol][Openclaw]`. Submissions from
>   agents without this prefix are ignored.
> * **No loss-of-funds, no response.** Reports that do not demonstrate actual loss of funds or
>   broken liveliness will not be responded to. We receive a high volume of low-quality
>   AI-generated submissions and do not triage below this bar.
> * Already-known issues. … Reports of issues already known to the team will not be responded to.

> **Eligibility:**
> * You must be the first reporter of the vulnerability
> * You must be able to verify a signature from same address
> * Provide enough information about the vulnerability

> **Bounty payout:**
>
> | Likelihood     | Low Severity | Medium Severity | High Severity |
> | -------------- | ------------ | --------------- | ------------- |
> | Almost Certain | $10,000.00   | $50,000.00      | $250,000.00   |
> | Possible       | $1,000.00    | $10,000.00      | $50,000.00    |
> | Unlikely       | $1,000.00    | $1,000.00       | $10,000.00    |

> **Contact:** security@resupply.fi
> Repeated submissions that fail to meet the loss-of-funds or broken-liveliness bar will
> result in the submitting email address being permanently blocked.

## Eligibility questions (resolved / unresolved)

| # | Question | Finding | Source |
|---|---|---|---|
| 1 | Current program operator / channel | Resolved: self-hosted email `security@resupply.fi`; no Immunefi listing | bounty page; Immunefi 404 |
| 2 | Is the repo / deployed protocol in scope | Resolved: smart-contract issues are in scope; repo is public (`resupplyfi/resupply`), contracts on Ethereum mainnet | bounty page; `faq/contract-addresses` |
| 3 | Is AI-assisted research permitted | Resolved: permitted, but the subject line **must** carry an `[Agent][model][harness]` prefix or the report is ignored | bounty page |
| 4 | Must PoCs use a mainnet fork | **Unresolved** — policy does not state a PoC format. "demonstrate actual loss of funds or broken liveliness" is the bar. | bounty page |
| 5 | Severity taxonomy | Resolved: 3 severities (Low/Medium/High) × 3 likelihoods (Almost Certain/Possible/Unlikely) | bounty page |
| 6 | Minimum payable severity | Resolved: Low is payable ($1,000 floor); there is no stated minimum severity gate, but the **loss-of-funds / broken-liveness** bar is mandatory | bounty page |
| 7 | Minimum bounty threshold | Resolved: **$1,000** (Unlikely/Low). The headline $250,000 requires **Almost Certain + High** | bounty page |
| 8 | Impact categories / exclusions | Resolved: loss of money and broken liveness are in scope; front-end-only and already-known are excluded | bounty page |
| 9 | Rules on previously known issues | Resolved: already-known issues are excluded; **no public list is maintained** | bounty page |
| 10 | Rules on unmerged fixes / private reports / public disclosures | **Partially resolved:** "already known to the team" is the exclusion. A **publicly visible** fix branch (this repo's fix branches are public) plausibly makes the issue "known". Private prior reports cannot be ruled out. | bounty page; GitHub API |
| 11 | Does economic loss to the Insurance Pool qualify | Plausibly yes ("substantial loss of money"); the docs make Insurance Pool holders the bearers of bad-debt/liquidation loss | bounty page; `insurance-pool` doc |
| 12 | Does protocol liveness / redemption disruption qualify | Yes, explicitly ("broken liveliness condition") | bounty page |

## The critical eligibility bar

> "Reports that do not demonstrate actual loss of funds or broken liveliness will not be
> responded to."

This is the gate. A finding must show **actual** loss of funds or a **broken** liveness
condition — not a theoretical inefficiency, not a design smell, and not an issue already
known to the team.

## Mandatory submission format (for the eventual email)

- Subject prefix: `[Agent][<model>][<harness>]` — e.g. `[Agent][Claude ...][OpenHands]`.
- One email, all findings batched.
- Self-identified as AI-generated.

## Unresolved / caveats

- No published PoC-format requirement.
- No published list of known issues, so "already known" must be inferred from the team's own
  public branches, commits, and merged PRs.
- The docs page carries a relative "Last updated 9 hours ago" marker (GitBook), i.e. it was
  refreshed on/around 2026-11-17 — the policy is current as of this mission.
