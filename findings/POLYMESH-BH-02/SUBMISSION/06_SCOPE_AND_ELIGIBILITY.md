# POLYMESH-BH-02 — Scope and eligibility notes

## Program

- **Program:** Polymesh Bug Bounty.
- **Official policy:** `https://polymesh.network/bug-bounty` (retrieved 2026-11-30).
- **Terms and Conditions:** `https://polymesh.network/bug-bounty/rules/` (retrieved
  2026-11-30).
- **Submission channel:** `bugbounty@polymesh.network`, with the report in the body of the
  email.
- **Maximum reward:** USD 40,000 for an exceptional critical impact demonstrated end to end
  against Mainnet code. There is no set amount, range, or minimum for any severity.
- **Discretion:** all eligibility, severity, and reward decisions are at Polymesh's sole and
  final discretion.

## In-scope asset

- Polymesh node / runtime, `pallet-identity`.
- The latest published release is `v8.2.1` (commit
  `f304ddc9675239deb3c81b5f6f8b98fb9d0260a1`). The vulnerable functions are present there,
  and the PoC passes on `v8.2.1`: 11 passed, 0 failed, 686 filtered out.
- The same code is present on the `develop` commit
  `5823de6d7c640934d2a1520144aa414c361a5cc8`, where the cold clean-clone build was run.
- The PoC runs in the repository's runtime test harness, which exercises the same pallet code
  and the same permission check as a live extrinsic.

## Why it is a security vulnerability

- It is an **authorization bypass**: a secondary key with one limited permission can perform
  a primary-key-only key-management operation.
- It is a **privilege escalation**: the attacker moves from a restricted secondary key to the
  identity's primary key (or to a full-permission secondary key).
- It is **persistent**: the attacker becomes the primary key; the legitimate primary key is
  demoted and cannot undo the change without the attacker's cooperation or governance.
- It affects **all assets and portfolios** controlled by the identity, not just one asset.
- It violates the project's own documented invariant:
  "a secondary key must never be able to escalate its own permissions"
  (`docs/spec/02-permissions.md` §6).

## Prerequisite and severity discussion

The attacker must control a secondary key to which the victim's primary key has granted the
`Identity.add_authorization` permission. This is not a default permission. The report should
state this plainly; it is the main reason a reviewer might argue the issue is "working as
documented" or "requires a privileged role".

The counter-argument, which the report makes:

- `Identity.add_authorization` is a narrow, plausible delegation for onboarding/key-management
  roles. It is not documented as equivalent to primary-key control.
- The pallet reserves the direct key-management extrinsics
  (`add_secondary_keys_with_authorization`, `set_secondary_key_permissions`,
  `remove_secondary_keys`, freeze/unfreeze) to the primary key. The authorization path is the
  two-phase equivalent of those operations and should enforce the same boundary.
- The project's own invariant says no path may let a secondary key escalate its permissions.
  The code enforces this for the direct path but not for `JoinIdentity`/`RotatePrimaryKey*`.
- A key manager who can invite a new key with limited permissions is not expected to be able
  to replace the primary key. The escalation is the vulnerability, not the delegation itself.

Severity recommendation: **Critical** if the program accepts privilege escalation from a
limited permission; **High** if the program treats the `add_authorization` permission as a
highly privileged role. Do not claim a specific payout.

## Payability analysis under the official rules

### Is it in scope?

Yes. The affected code is `pallet-identity` in the Polymesh node Rust source, deployed in the
Mainnet runtime. The policy's in-scope list includes "the Polymesh node Rust source code and
associated released binaries, as deployed in the Mainnet runtime." The finding is not in the
out-of-scope list (user-deployed contracts, test code, legacy confidential assets, websites,
third-party/upstream dependencies).

### Is it reproducible in the latest published release?

Yes. The latest published release is `v8.2.1` (commit
`f304ddc9675239deb3c81b5f6f8b98fb9d0260a1`). The vulnerable functions are present there, and
the PoC passes on `v8.2.1`: 11 passed, 0 failed, 686 filtered out. The policy requires
reproducibility in the latest published release; this satisfies it. The same code also exists
on the `develop` commit `5823de6`, where the cold clean-clone build was run.

### What severity could apply?

The policy's illustrative table:

- **CRITICAL:** "takeover of an identity the attacker has no rights to."
- **HIGH:** "bypass of compliance rules, transfer restrictions, or permission checks by an
  attacker holding no relevant permission."

The impact is identity takeover, which is the CRITICAL example. But the attacker holds a
secondary key with `Identity.add_authorization`, so the "no rights" / "no relevant permission"
language is not a clean fit. A defensible position is **High**, with **Critical** arguable if
Polymesh treats a narrow `add_authorization` delegation as giving no rights to the identity.
The program has no fixed severity-to-payout mapping.

### The clause that matters most

The policy says, under "Likelihood and prerequisites":

> "So is a key or agent that already holds some permission on the target exceeding it, unless
> the finding bypasses the underlying authorization completely."

This is the main payability risk. The attacker is a key that already holds
`Identity.add_authorization` and exceeds it. The counter-argument is the exception: the
underlying authorization for key management is **primary-key-only** (`ensure_primary_key` on
the direct extrinsics), and the generic `add_authorization` path bypasses that authorization
completely. The permission held is a generic authorization-creation permission, not
key-management authority. The repository's own invariant says a secondary key must never be
able to escalate its own permissions. On that reading, the finding is a complete bypass of the
primary-key boundary, not a mere "key with some permission doing a slightly larger version of
its job."

The opposite reading is also available to Polymesh: a permissioned secondary key is an
"already-privileged position", and the policy says attacks requiring "other already-privileged
positions" do not qualify. A reviewer could classify this as a privileged-key issue and rate
it lower or decline it. This is the honest risk.

### Other non-qualifying issues to check

- **"Behavior that the documentation or specification describes as intended."** The extrinsic
  table says `add_authorization` is callable by any permissioned key, but the spec's §6
  invariant says a secondary key must never escalate its own permissions. The escalation is
  not described as intended. This is the strongest answer to the "documented behavior"
  objection.
- **"Duplicates, known issues, issues already fixed ... audit reports."** The audit search
  found no match; the SRLabs `add_authorization` item is a weight/DoS issue. The program's own
  duplicate check is authoritative.
- **"Attacks that require control of on-chain governance, a supermajority of validators/
  operators, or other already-privileged positions."** The attacker does not need governance
  or validators; the prerequisite is a delegated secondary key. Whether that is an
  "already-privileged position" is the judgment call above.

### Payout conditions

The Terms allow Polymesh to require identity verification and sanctions screening before a
Bounty Payout, and no payout is made to sanctioned individuals, entities, or residents of
sanctioned countries. The program is discretionary. These conditions are separate from the
technical eligibility of the finding.

### Conclusion

**In scope and eligible to be assessed; potentially payable.** The finding satisfies the
in-scope asset and latest-release reproduction requirements. The likely outcome is a
**High**-severity reward, with **Critical** arguable; the main risk is the policy's "key that
already holds some permission" clause and the "already-privileged position" exclusion. No
payment is guaranteed; Polymesh decides in its sole discretion. Do not claim a specific
amount.

## Duplicate / known-issue check

The `audit/` directory in the repository was searched:

- **Hashlock v8.0.0** (`Polymesh Audit Report - Hashlock v8.0.0.pdf`): finding list
  H-01…H-04, M-01…M-06, L-01…L-11. It covers settlement, staking, asset, STO, relayer, and
  snapshot. It does not list this identity authorization escalation.
- **SRLabs v6** (`Polymesh v6 audit - SR Labs.pdf`): the only `add_authorization` item is a
  weight/DoS issue (inadequate weight for the extrinsic), not a permission escalation.
- **Hacken v7** (`Hacken - Polymesh v7.0.0 Audit.pdf`): covers contracts, staking, and related
  changes; no matching identity authorization finding.
- **Atredis v5** and **Least Authority P-DART**: different scopes; no matching finding.

This is not a guarantee of novelty. The program's own duplicate check is authoritative.

## Disclosure status

Not disclosed. No email, issue, pull request, or bounty submission has been sent. The operator
decides whether and when to submit.
