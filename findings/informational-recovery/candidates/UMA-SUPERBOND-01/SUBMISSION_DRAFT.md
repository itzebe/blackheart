# UMA-SUPERBOND-01 — submission draft (prepared, **not sent**)

**Status: DRAFT — NOT SENT. Sending requires the operator's explicit approval.**

The doctrine is that submission is *prepared*, never sent (`blackheart/bounty`,
`docs/BOUNTY.md`). This file records the draft, the reasoning behind its framing,
and the exact conditions under which it may be sent.

| Item | Value |
| --- | --- |
| Recipient | `bugs@umaproject.org` (from the program's own page) |
| Channel | email, as the policy specifies: "Please email your submissions to <bugs@umaproject.org>." |
| Body | [`submission_email.txt`](submission_email.txt) — plain text, paste-ready |
| Determination | **NOT PAYABLE** (`C_VALID_NOT_PAYABLE`) — see [`ELIGIBILITY_REASSESSMENT.md`](ELIGIBILITY_REASSESSMENT.md) |
| Ask of UMA | scope confirmation only; no reward is claimed |
| Sent? | **No.** No message has been sent to UMA or anyone else. |

## Why this is framed as an out-of-scope courtesy report

The determination is NOT PAYABLE, so the draft must not read as a bounty claim. It
does four things in order:

1. **States the scope position first**, before the technical detail, so nobody at UMA
   spends time on eligibility they will not grant: the contract is not deployed by
   UMA, so it is not in scope as I read the policy.
2. **Reports the defect anyway**, with the mechanism, the exact lines, the pinned
   commit and a runnable reproduction — the value to UMA is the information, not the
   payout.
3. **Asks one question** — do you consider it in scope? — which is the only route by
   which the determination could move to POTENTIALLY PAYABLE (Q4 of the
   reassessment). UMA's answer is the evidence I cannot obtain myself.
4. **Commits to confidentiality** on the program's stated terms: "Keep the details
   of any discovered vulnerabilities confidential until they are publicly announced
   by Risk Labs."

## What the draft deliberately does not do

* It does not claim eligibility, does not mention a reward, and does not cite the
  program's payout table.
* It does not describe the defect as "critical" or "exploitable in production". No
  deployment exists, and the census in Q9 found none anywhere.
* It does not include the research score. A score is prioritisation metadata and has
  no place in a report to a program.
* It does not name or speculate about any integrator, and it does not reference the
  two unrelated third-party escalation managers found on mainnet.
* It does not attach keys, addresses of my own infrastructure, or anything that
  identifies a third party.

## Pre-send checklist (all must be true)

- [ ] The operator has approved sending, in writing.
- [ ] The recipient address still matches the live policy page
      (`docs.uma.xyz/resources/audit-and-bug-bounty-programs`, SHA-256
      `726e52e4…b233880` as captured on 2026-11-18 and re-verified 2026-11-21).
- [ ] The defect still exists at UMA's `master` (re-check
      `evidence/current_source_check.txt` against a fresh fetch).
- [ ] No public disclosure exists that would make this a duplicate
      (`evidence/novelty_check.txt` re-run).
- [ ] The AI-assistance line at the top of the body is kept.
- [ ] `[NAME]` / `[CONTACT]` are filled in.

If any box cannot be ticked, the draft is not sent.

## If UMA answers

* **"In scope, send it through the program"** → record the reply verbatim in
  `evidence/`, re-run `blackheart bounty gate` with the reply as the policy
  evidence for Q4, and the disposition moves to `B_POTENTIALLY_PAYABLE`. It does not
  become `PAYABLE` until the technical and eligibility records are complete.
* **"Out of scope"** → the determination stands, the reply is recorded, and the
  candidate closes as `C_VALID_NOT_PAYABLE` with the confirmation attached.
* **No reply** → nothing changes. Silence is not eligibility.
