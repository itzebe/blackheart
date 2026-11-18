# POLICY_INTERPRETATION.md — what the official Resupply bounty policy actually says

**Mission 02** · 2026-11-18 · independent adversarial review of Mission 01.
All quotes below are verbatim from primary sources; retrieval dates are stated.

---

## 1. Sources (primary)

| # | Source | Retrieved | Notes |
|---|--------|-----------|-------|
| S1 | `https://docs.resupply.finance/faq/bug-bounties.md` (GitBook, current) | 2026-11-18 | HTTP 200, 3935 bytes. **Byte-identical** to `mission01/evidence/bounty_policy_page.md` (diff = 0). |
| S2 | Wayback snapshot `20260810191735` of the same URL | 2026-08-10 19:17:35 UTC (captured), fetched 2026-11-18 | Older policy version. |
| S3 | Wayback CDX index for the page | fetched 2026-11-18 | Snapshots: `20260515040339`, `20260720183056`, `20260810191735`. **No snapshot after 2026-08-10.** |
| S4 | GitBook `ask=` Q&A endpoint on the same page | fetched 2026-11-18 | Program-maintained doc answer (secondary, but authored by the docs system from the page text). |
| S5 | `https://docs.resupply.finance/faq/audits.md` | fetched 2026-11-18 | Lists yAudit (2025-01-11) and ChainSecurity (2025-02-28); repo `audits/` also holds CurveLend-Operators, sreUSD, Inflation-Fixes, v2. |

Mission 01's policy capture is **accurate and current** (S1 == mission01 copy). Mission 01 did not,
however, examine the *version history* (S2/S3) or the precise wording distinctions below.

---

## 2. Exact current text (S1) — the clauses that matter

> **Scope:** Issues which can lead to substantial loss of money, critical bugs like a broken
> liveliness condition or irreversible loss of funds.

> **Exclusions:**
> * Already known vulnerabilities (no complete public list is publicly maintained — absence from
>   docs does not mean unknown to the team)..
> * Vulnerabilities in front-end code not leading to smart contract vulnerabilities.

> **Submission requirements:**
> * One email per batch. …
> * AI agents must identify themselves. … prefix … \[Agent]\[GPT 6.1 Sol]\[Openclaw]. Submissions
>   from agents without this prefix are ignored.
> * No loss-of-funds, no response. Reports that do not demonstrate actual loss of funds or broken
>   liveliness will not be responded to. …
> * Already-known issues. We do not publish a full list of known issues. Reports of issues already
>   known to the team will not be responded to.

> **Eligibility:**
> * You must be the first reporter of the vulnerability
> * You must be able to verify a signature from same address
> * Provide enough information about the vulnerability

> Repeated submissions that fail to meet the loss-of-funds or broken-liveliness bar will result in
> the submitting email address being permanently blocked.

## 3. The older text (S2, 2026-08-10) — materially different

Verbatim extract of the archived page:

> **Scope:** Issues which can lead to substantial loss of money, critical bugs like a broken
> live-ness condition or irreversible loss of funds.
> **Disclosure policy:** Let us know as soon as possible upon discovery of a potential security
> issue. Provide us a reasonable amount of time to resolve the issue before any disclosure to the
> public or a third-party.
> **Exclusions:** Already known vulnerabilities. Vulnerabilities in front-end code not leading to
> smart contract vulnerabilities.
> **Eligibility:** You must be the first reporter of the vulnerability … verify a signature from
> same address … Provide enough information about the vulnerability.
> **Bounty payout:** … table …
> **Contact:** contact@resupply.fi

Differences vs S1:

| Element | S2 (≤ 2026-08-10) | S1 (current, 2026-11-18) |
|---|---|---|
| "Already known" exclusion | `Already known vulnerabilities.` | `Already known vulnerabilities (no complete public list … absence from docs does not mean unknown to the team)..` |
| "Already-known issues" submission bullet | **absent** | **present** ("Reports of issues already known to the team will not be responded to.") |
| "No loss-of-funds, no response" | **absent** | **present** |
| AI-agent self-identification | **absent** | **present** |
| Batch rule | **absent** | **present** |
| "permanently blocked" warning | **absent** | **present** |
| Contact address | `contact@resupply.fi` | `security@resupply.fi` |

**Consequence for Mission 02.** For a Finding-B-era report (defect remediated 2026-08-16), the policy
*in force at that time* was S2, which already had the **"first reporter"** eligibility bullet and an
**"already known vulnerabilities"** exclusion — but did **not** contain the emphatic
"known-to-the-team" phrasing or the loss-of-funds gate. The *current* policy (S1) adds the emphatic
phrasing and the strict bar. Both versions are silent on several questions below. **The exact date
S1 replaced S2 is unresolved** (no Wayback snapshot after 2026-08-10).

---

## 4. Clause-by-clause meaning and scope

For each item the directive asked about, the policy text and its reading:

1. **First-reporter requirement.** S1/S2: "You must be the first reporter of the vulnerability."
   *Literal reading:* first **reporter** (first to *report to the program*). It does **not** say
   "first discoverer". The policy never equates the two. This is the single most important wording
   fact, and Mission 01 blurred it.
2. **Already-known issue exclusion.** S1/S2: "Already known vulnerabilities." S1 adds
   "Reports of issues already known to the team will not be responded to." The exclusion is keyed
   to **the team's knowledge**, not to the existence of a fix. **The policy does not say "an issue
   fixed before submission is automatically ineligible."** Mission 01's assertion of such a rule
   is an over-reach — the operative test is team knowledge, and a fix is only *evidence* of it.
3. **Previously reported but unresolved.** Not addressed. A "known" issue need not be fixed.
4. **Privately known issues.** Covered by the same "already known to the team" language — private
   knowledge counts. (And the S1 parenthetical explicitly warns that absence from docs ≠ unknown.)
5. **Publicly disclosed issues.** Not explicitly addressed. "Already known" plausibly includes
   public disclosure, but the policy speaks of the *team's* knowledge.
6. **Identified internally but not yet fixed.** Covered by "already known to the team". Ineligible
   on the knowledge test regardless of fix status.
7. **Fixed before a report is submitted.** *Not* an explicit exclusion. Eligibility turns on team
   knowledge and first-reporter status, not on fix existence. **Mission 01's implied rule is not in
   the text.**
8. **Fixed after an independent researcher discovers them.** The normal, eligible case — provided
   the researcher reports before the team knew and is the first reporter. Nothing in the policy
   penalises this.
9. **Duplicate submissions.** "One email per batch … or they get treated as one duplicate set."
   Governs email mechanics, not novelty.
10. **Independent rediscovery.** Not addressed explicitly; subsumed by the team-knowledge and
    first-reporter tests. An independent rediscovery of an issue the team already knew is excluded
    by clause 2.
11. **Materially different root causes / attack paths.** Not addressed. The exclusion is framed per
    "vulnerability"/"issue"; the policy gives no rule that a materially different attack path
    re-opens a known root cause. Conversely it gives no rule that it cannot. Unresolved by text.
12. **Reward eligibility after remediation.** Not addressed. No clause says "post-fix reports are
    ineligible." The bar is knowledge + first-reporter + loss/liveness.
13. **Program discretion.** S1 gives the program discretion in *triage* ("will not be responded
    to") but does not publish a discretionary payment window. No "we may pay at our discretion for
    already-fixed issues" language exists.

**Key textual conclusions.**
- The policy **does not** contain a "fixed-before-report ⇒ ineligible" rule. Mission 01's phrasing
  ("fails the first-reporter rule" *because* it was fixed) is imprecise: the true tests are
  (a) the team already **knew**, and (b) the researcher is not the **first reporter**.
- The **first-reporter** test is about *reporting to the program*, and it is logically impossible
  to be the first reporter of an issue the team already knew and fixed — so the two clauses
  coincide in practice, but they are distinct claims requiring distinct evidence.
- The **loss-of-funds / broken-liveness** gate is a separate, independent bar. An issue can fail
  the bounty on that gate even if it were novel.
- The exclusion is about the **team's knowledge of the exact issue**, not about a related change.

## 5. GitBook Q&A (S4) — the program's own stated reading

Question posed to the docs system: *"If the Resupply team independently discovers and fixes a
vulnerability before a researcher reports it, is a later report of that same issue eligible?"*

Answer returned (verbatim): *"**No.** The policy excludes vulnerabilities already known to the
team … It also requires the reporter to be the first to report the vulnerability. So a later report
of an issue the Resupply team already discovered and fixed would not be eligible. **The policy does
not list 'a fix already exists' as a separate exclusion; the relevant exclusion is that the issue
was already known to the team.**"*

This confirms §4: the operative test is **team knowledge**, with the fix as evidence of it.

---

## 6. What the policy does *not* resolve (honest gaps)

- Whether a fix in the **public repo but not deployed**, or **deployed but unmerged**, counts as
  "known to the team". (The parenthetical strongly implies internal knowledge suffices.)
- Whether **materially different attack paths** on a known root cause are separately eligible.
- The **exact date** the strict clauses were added (bounded only to "after 2026-08-10").
- Any **discretionary payment** for already-known-but-unreported issues. None is published.

These gaps are why the verdicts below rely on the **team-knowledge chronology**, not on the mere
existence of a fix.
