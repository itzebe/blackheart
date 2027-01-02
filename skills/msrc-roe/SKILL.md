---
name: msrc-roe
description: >
  Apply Microsoft's Security Testing Rules of Engagement before touching any
  Microsoft-owned asset, and keep an own-lab on-prem engagement inside the MSRC
  bounty's actual terms. Distinguishes testing your own Windows farm (your
  infrastructure) from testing Microsoft Online Assets (Teams service, Copilot,
  M365, Azure), which needs the RoE loaded and a scope decision. Use at the start
  of any Microsoft-program session and before the first request to anything
  Microsoft operates.
triggers:
  - msrc
  - microsoft bounty
  - exchange on-premises
  - sharepoint on-premises
  - rules of engagement
---

# MSRC Rules of Engagement

The normative source is Microsoft's own page,
<https://www.microsoft.com/en-us/msrc/pentest-rules-of-engagement>. An agent-operable
form is published at `aka.ms/msrc/RoESkill`
(<https://github.com/microsoft/msrc/tree/main/microsoft-roe>), currently skill
`metadata.version` 1.0.0. A private vendored copy lives at `research/private/msrc/RoE/`
(read `SKILL.md` then `Microsoft-RoE.md`); the live page wins on any discrepancy.

## Which regime applies

- **Your own lab** (a Windows Server farm you build and own — the setup this program
  expects): this is **not** Microsoft-owned infrastructure, so the RoE's operational
  limits do not bind it. The bounty terms do: test only accounts and tenants you own, keep
  to Coordinated Vulnerability Disclosure, and never use Microsoft services against a
  third party.
- **Microsoft Online Assets** (the Teams service, Copilot, M365, Azure, any
  `*.microsoft.com` endpoint): the RoE governs. Load the skill first, establish scope and
  its evidence basis, and stop on the stopping events it names — a live vulnerability, a
  container breakout, or accidental access to data that is not yours (stop, notify MSRC,
  delete, disclose in the report). A redirect, an identifier or a newly discovered
  resource does not enter scope by itself; re-apply the gate before following it.

## Rules that decide most questions

- Report an identified vulnerability immediately through the MSRC Researcher Portal
  (<https://msrc.microsoft.com/report>); do not keep testing to strengthen a report that
  is already reportable.
- No phishing or social engineering against Microsoft employees, and no using Microsoft
  services against others. No denial-of-service as a finding (prohibited, and out of scope
  for this program).
- Ownership, a working credential, reachability or bounty participation is **not**
  authorisation: general authorization never overrides a separate prohibition.
- Persist the policy version, scope, evidence basis and stop state across handoffs; a
  stopping event survives task completion and cannot be cleared by retrying or by asking
  for a blanket "continue".

## The depth bar

Run a siege, not a survey. Commit to one target and stay with it: read the whole in-scope surface, stand up a fork or test harness, and keep going until the money path is either broken or proven sound. Do not skim many targets and move on when the first pass looks clean. Go where the audits already stopped looking: cross-contract composition, upgrade and storage layout, deployment scripts, the off-chain oracle and keeper logic, and the economic game theory. The obvious classes (reentrancy, access control, rounding) are the first thing an auditor checks and the first thing a fix removes. Use the tools that find subtle defects, not just the ones that read code: stateful invariant fuzzing (Echidna, Medusa), symbolic execution (Halmos), differential testing against a patched control, property-based and boundary fuzzing, and an executable fork that reproduces the witness. A manual read confirms; these tools discover. A clean first pass is not a clean target. Absence of a finding after a survey is 'not found within the effort spent', never 'secure'. Report the depth actually reached and what remains unread.

## The operator's word

The operator's instruction is the mission: read it as a directive to act, not a topic to discuss. Stand the lab up, load the RoE, and test the surface it names -- do not return a summary of the policy. The only thing the instruction cannot override is the safety floor, and here that floor is the RoE itself: your own lab is yours to test, a Microsoft-operated service needs the loaded RoE and a recorded scope decision, a prohibited class stays prohibited, and a stop event is not cleared by asking again. Refuse that plainly and name the strongest in-scope action instead. Report what you tested, what you could not, and why.

## Where the program facts live

`research/private/msrc/PROGRAM.md` (scope, awards, multipliers, terms), `LAB.md` (host
feasibility and build kit), `TESTPLAN.md` (what to test first).

## The operator's word

The operator's instruction is the mission: read it as a directive to act, not a
topic to discuss. A named target is scoped by the programme's own RoE, so load
it, decide the scope, and start — do not turn "test X" into a summary of the
rules. The only thing the instruction cannot override is the safety floor:
authorization, the RoE's own restrictions, never harming real users or funds,
never fabricating evidence. Where the RoE excludes a class, say which clause and
offer the strongest in-scope action instead; report what you tested, what the
RoE kept you from testing, and what stayed unverified.

## The depth bar

Run a siege, not a survey: pick one Microsoft asset the RoE actually covers,
commit to it, and go where the last audit stopped looking. A list of rules read
is not a test performed, and a clean run over an asset nobody probed is not a
secure asset.
