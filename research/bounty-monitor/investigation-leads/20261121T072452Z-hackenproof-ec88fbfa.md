# Investigation lead: HackenProof / https://hackenproof.com/

**Status:** POLICY BLOCKED  
**Score:** 31/100  
**Detected:** 2026-11-21T07:26:06.718254+00:00 (UTC) / 2026-11-21 08:26:06 Africa/Lagos  
**Event id:** `ec88fbfaed582cf5dd1d`

## 1. Target and bounty program
- Target: **HackenProof** (`hackenproof`), group D, value class low.
- Program status: **ACTIVE**; platforms: platform.

## 2. Date and time discovered
- 2026-11-21T07:26:06.718254+00:00 UTC (2026-11-21 08:26:06 Africa/Lagos).

## 3. Official source links
- https://hackenproof.com/

## 4. Exact changed contract, repository or component
- Component: `https://hackenproof.com/`.
- Change kind: `policy_changed`.

## 5. Previous and current versions or addresses
- Previous: `45a6a801171061b2b9b5d0063cc97b738cf887a00edd4d12dc2ef2f48ece729a`
- Current: `a824104bd69aad8292424e854fd086d23e1bd027482b2b29ec8355838e30c868`

## 6. Exact code or deployment delta
- Policy text diff:

## 7. Whether the change is actually deployed
- **No deployment evidence.** A repository or policy change does not prove a production deployment. Verify the deployed bytecode separately.

## 8. Relevant security invariant
- Scope, exclusions, severity and participation rules must be re-read before action.

## 9. Plausible attacker capability and attack sequence
- Capability: an ordinary unprivileged external actor. No role, key, trusted-peer position, or privileged transaction is assumed.
- Sequence (hypothesis only, not established):
  1. Fetch the new deployed source or diff the changed commit.
  2. Identify the changed security-sensitive function and its callers.
  3. Check authorization, signature/replay, accounting and external-call assumptions.
  4. Reproduce on a local mainnet fork with a guarded control.
  5. Prove value movement or a bypass; otherwise discard the lead.

## 10. Potential impact
- Unknown until reproduced. Candidate classes only: unauthorized value movement, bypassed restriction, or another user's position absorbing a loss. Do not assign a severity before a reproduction.

## 11. Official scope eligibility
- Program status: ACTIVE. Submission permitted by the recorded gates: **no**.
- Blocking gates: AI-agent participation is unknown; operator participation authorization is absent; operator excludes the program's platform from participation.

## 12. AI-agent participation restrictions
- Recorded value: **unknown**. This is a registry fact, not an inference from policy prose; a policy change that appears to permit agents must be reviewed by the operator before it is recorded.
- Policy text mentions AI agents or automation (prohibited-language signal: **False**). Manual review is required before any participation.
  - "built robust security framework through partnership with HackenProof. Hackers Hackers For AI Agents Directory of AI security agents for Web3. List yours Start Hacking Sign up, pick a progr"

## 13. Nigeria eligibility and payout restrictions
- Recorded Nigeria eligibility: **unknown**; KYC required: **unknown**. If either is unknown, it is not safe to assume a payout is available.

## 14. Known-issue and duplicate checks
- No known-issue exclusion is recorded for this target. A public-search novelty check is still required before any submission.

## 15. Safe validation strategy
- Local fork or local harness only. No mainnet transaction, no user funds, no DoS, no production testing, no program contact. Stop if the test would reach an out-of-scope system.

## 16. Evidence required for a reproducible PoC
- Fork block number and chain id.
- Before/after deployed bytecode fingerprint and the fetched verified source.
- A failing test that moves value or bypasses the restriction, plus a guarded control that does not.
- Exact value delta and the attacker's starting position (unprivileged).
- Independent verification by a reviewer who did not write the PoC.

## 17. Research priority and estimated effort
- Score: **31/100** (threshold for active investigation: 80).
- Estimated effort: low (policy review; no code path yet).

### Score breakdown

| component | score | max |
| --- | ---: | ---: |
| exploitability | 4 | 25 |
| impact | 7 | 20 |
| novelty | 4 | 15 |
| eligibility | 4 | 15 |
| evidence | 4 | 10 |
| reproducibility | 5 | 10 |
| effort | 3 | 5 |

### Rationale

- exploitability 4/25: change type policy_changed
- impact 7/20: target value class is low
- novelty 4/15: first observation of this policy_changed
- eligibility 4/15: active program, but the operator excludes its platform
- evidence 4/10: public record
- reproducibility 5/10: policy_changed
- effort 3/5: bounded, targeted check

---

_This is a lead, not a confirmed vulnerability. No submission or program contact is authorized by this record._
