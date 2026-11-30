# POLYMESH-BH-02 — Secondary key can rotate the primary key and take over the identity

**Status:** PROVEN in the runtime test harness. Not disclosed.
**Target:** Polymesh node, `pallet-identity`
**Source tree:** latest published release `v8.2.1` (commit
`f304ddc9675239deb3c81b5f6f8b98fb9d0260a1`); also reproduced on `develop`
commit `5823de6d7c640934d2a1520144aa414c361a5cc8` (`5823de6`)
**Date:** 2026-11-30
**Severity:** Critical / High (authorization bypass / identity takeover; see §2 and the
scope/eligibility notes)
**CWE:** CWE-269 (Improper Privilege Management), CWE-862 (Missing Authorization)

---

## 1. Summary

A secondary key that holds only the `Identity.add_authorization` extrinsic permission can
issue a `RotatePrimaryKeyToSecondary` authorization for an attacker-controlled account. The
attacker accepts the authorization, becomes the **primary key** of the victim identity, and
the legitimate primary key is demoted to a secondary key with empty permissions.

The same permission also lets the secondary key issue a `JoinIdentity(Permissions::default())`
authorization, adding a new secondary key with **full** permissions.

The pallet already treats key management as primary-key-only:
`add_secondary_keys_with_authorization`, `set_secondary_key_permissions`,
`remove_secondary_keys`, `freeze_secondary_keys` and `unfreeze_secondary_keys` all call
`ensure_primary_key`. The generic `add_authorization` path does not, and it accepts
`JoinIdentity` and `RotatePrimaryKey*` payloads without checking the caller's role or the
granted permissions. A limited secondary key therefore escalates to full control of the
identity.

## 2. Impact

An attacker who controls a secondary key with `Identity.add_authorization` can:

- rotate the primary key to an attacker-controlled account (`RotatePrimaryKeyToSecondary`);
- add a new secondary key with `Permissions::default()` (full access) (`JoinIdentity`);
- then use the new primary/full key to transfer assets, move portfolio funds, change
  permissions, remove the legitimate keys, and act as the identity everywhere the identity
  has authority.

The legitimate primary key is demoted to a secondary key with the permissions chosen by the
attacker (empty in the PoC). The takeover is persistent until governance intervention.

The attacker does **not** need asset, portfolio, settlement, or any other permission. The
only permission required is `Identity.add_authorization`, which is a plausible delegation for
a key-management or onboarding role. `Permissions::default()` is permissive (full access) and
includes `Identity.add_authorization`, so a secondary key added with the default permissions
also has the takeover path, even though `set_secondary_key_permissions` is primary-only.

## 3. Affected code

| File | Lines | Role |
|---|---|---|
| `pallets/identity/src/lib.rs` | 698-710 | `add_authorization` extrinsic; calls `base_add_authorization` |
| `pallets/identity/src/auth.rs` | 30-49 | `base_add_authorization`: `ensure_perms(origin)` then only length-checks `JoinIdentity`/`RotatePrimaryKeyToSecondary` |
| `pallets/identity/src/auth.rs` | 52-91 | `add_auth`: stores `authorized_by: from` (the DID, not the primary key) |
| `pallets/identity/src/keys.rs` | 364-379 | `base_rotate_primary_key_to_secondary`: accepts the auth and calls `common_rotate_primary_key` |
| `pallets/identity/src/keys.rs` | 296-330 | `common_rotate_primary_key`: replaces the primary key and optionally demotes the old primary |

Line numbers are from `v8.2.1`. The same functions are present at the `develop` commit
`5823de6` with the same logic.

The vulnerable check is the absence of a check. `base_add_authorization` does:

```rust
let from_did = Self::ensure_perms(origin)?;
if let AuthorizationData::JoinIdentity(perms)
| AuthorizationData::RotatePrimaryKeyToSecondary(perms) = &authorization_data
{
    Self::ensure_perms_length_limited(perms)?;
}
Ok(Self::add_auth(from_did, target, authorization_data, expiry)?)
```

`ensure_perms` only proves that the caller may call `Identity.add_authorization`. It does not
prove that the caller is the primary key, and it does not compare the permissions in the
authorization with the caller's own permissions. `add_auth` records `authorized_by` as the
DID, so the later acceptance path cannot tell whether the authorization came from the primary
key or from a secondary key.

## 4. Why this is a vulnerability, not the documented behavior

The internal specification says `add_authorization` is callable by "any permissioned key of
issuer DID" (`docs/spec/01-identity-keys.md`, extrinsic table). That is the documented
capability. The same specification also states the invariant:

> "When adding a new 'identity administration' extrinsic, decide explicitly whether secondary
> keys may call it; default to primary-only for anything that changes the key set or
> permissions (a secondary key must never be able to escalate its own permissions)."
> — `docs/spec/02-permissions.md`, §6

and the review checklist:

> "No path grants a secondary key the ability to modify its own or others' permissions."
> — `docs/spec/02-permissions.md`, §9

`RotatePrimaryKey*` and `JoinIdentity` are exactly the operations that change the key set and
grant permissions. The code enforces the primary-only boundary on the direct key-management
extrinsics but not on the authorization path. A secondary key with `add_authorization` can
therefore do what `set_secondary_key_permissions` explicitly forbids it to do. The existing
test `only_primary_key_can_add_secondary_key_permissions` confirms the intended boundary for
the direct path; BH-02 is the bypass through the two-phase authorization path.

The primary key granted `add_authorization`, but that permission is not documented as
"equivalent to primary-key control". A key manager trusted to invite new keys is not
expected to be able to replace the primary key. The escalation is the vulnerability.

## 5. Attack scenario

1. Alice is an identity with primary key `A`. Alice adds Bob's key `B` as a secondary key
   with a restricted permission set that contains only `Identity.add_authorization`
   (for example, a key-manager/onboarding role).
2. Bob creates an authorization:
   `add_authorization(target = C, data = RotatePrimaryKeyToSecondary(Permissions::empty()))`.
   The permission check passes because Bob has `Identity.add_authorization`.
3. Charlie (the attacker, key `C`) calls `rotate_primary_key_to_secondary(auth_id)`.
4. `common_rotate_primary_key` sets `C` as the primary key of Alice's identity and demotes
   `A` to a secondary key with empty permissions.
5. Charlie now controls the identity. Alice's original key can no longer perform
   primary-only actions.

A second variant uses `JoinIdentity(Permissions::default())` to add `C` as a full-permission
secondary key without rotating the primary key. Both variants are covered by the PoC.

## 6. Proof of concept

The PoC is a pair of tests appended to `pallets/runtime/tests/src/identity_test.rs`. The full
test code is in `SUBMISSION/04_poc_test.rs`; the patch is `SUBMISSION/03_poc_tests.patch`.

Key points of the test setup:

- `add_secondary_key_with_perms(alice.did, bob.acc(), bob_perms)` gives Bob only
  `Identity.add_authorization`.
- `pallet_permissions::with_call_metadata::<TestStorage, _>(call.get_call_metadata(), ...)`
  simulates the real extrinsic metadata (`Identity.add_authorization`), so the permission
  check is the same one a live transaction uses.
- The rotation test then calls `Identity::rotate_primary_key_to_secondary(charlie.origin(),
  auth_id)` and asserts `Identity::get_primary_key(alice.did) == charlie.acc()`.
- The join test asserts Charlie's permissions are `Permissions::default()`.

Observed result (both tests pass):

```
running 11 tests
test identity_test::secondary_key_can_rotate_primary_key ... ok
test identity_test::secondary_key_can_grant_full_permissions ... ok
test identity_test::only_primary_key_can_add_secondary_key_permissions ... ok
...
test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 686 filtered out
```

The existing `only_primary_key_can_add_secondary_key_permissions` test passes in the same run,
which shows the direct path is protected and the authorization path is the bypass.

Fresh reproduction (2026-11-30): the same patch was applied to a fresh clone of
`PolymeshAssociation/Polymesh` at commit `5823de6d7c640934d2a1520144aa414c361a5cc8`, and the
test crate was rebuilt cold in Docker (`rust:latest`, pinned `nightly-2026-09-01`, 4 vCPU).
The cold build finished in 8m 22s and all 11 tests passed (686 filtered out). Full log:
`evidence/bh02_fresh_repro.log`.

The same patch was then run against the latest published release, `v8.2.1` (commit
`f304ddc9675239deb3c81b5f6f8b98fb9d0260a1`): 11 passed, 0 failed, 686 filtered out. The
rebuild was incremental (1m 34s) because the target cache was reused; the v8.2.1 source has
the same `base_add_authorization`, `base_rotate_primary_key_to_secondary` and
`common_rotate_primary_key`. Full log: `evidence/bh02_v821_repro.log`.

## 7. Reproduction

From the `polymesh-node` checkout:

```bash
export CARGO_HOME=/workspace/build/cargo
export RUSTUP_HOME=/workspace/build/rustup
export PATH=/workspace/build/cargo/bin:$PATH

# Apply the PoC patch (or append SUBMISSION/04_poc_test.rs to
# pallets/runtime/tests/src/identity_test.rs).
git apply SUBMISSION/03_poc_tests.patch

SKIP_WASM_BUILD=1 cargo test -p polymesh-runtime-tests --locked --lib -- \
  secondary_key_ --nocapture
```

Expected: the two `secondary_key_can_*` tests pass. The build takes about 8-13 seconds
incremental on the prepared workspace; a cold build of the runtime test crate takes longer.

The tests do not require a live network, a node, or any credentials.

## 8. Root cause

`base_add_authorization` conflates two different authorities:

- the authority to call `Identity.add_authorization`, which a secondary key may hold; and
- the authority to change the identity's primary key or grant permissions, which the pallet
  reserves to the primary key.

The authorization payload is stored with `authorized_by: from` (the DID), losing the
distinction between a primary-key issuer and a secondary-key issuer. The acceptance path
(`accept_auth_with`) validates the authorization's existence and expiry but not the issuer's
role. There is no `ensure_primary_key` check for `JoinIdentity`, `RotatePrimaryKey`, or
`RotatePrimaryKeyToSecondary`, and no subset check between the caller's permissions and the
permissions being granted.

## 9. Remediation

At least one of the following, preferably the first:

1. **Primary-only key-management authorizations.** In `base_add_authorization`, require the
   caller to be the primary key when `authorization_data` is `JoinIdentity`,
   `RotatePrimaryKey`, or `RotatePrimaryKeyToSecondary`. Use `ensure_primary_key(origin)`
   instead of `ensure_perms(origin)` for those payloads. This matches the existing
   primary-only checks on `add_secondary_keys_with_authorization`,
   `set_secondary_key_permissions`, `remove_secondary_keys`, and the freeze/unfreeze calls.
2. **Permission-subset enforcement.** If secondary keys must be allowed to issue these
   authorizations, require the granted `Permissions` to be a subset of the caller's
   permissions, and forbid a secondary key from granting `Permissions::default()` or any
   permission it does not itself hold. This is a weaker fix because it still lets a
   sufficiently privileged secondary key rotate the primary key.
3. **Record the issuer key.** Store the issuing key (not only the DID) in the authorization
   and require it to be the primary key at acceptance time. This is useful defense in depth
   even with fix 1.

Add regression tests for both the rotation and join variants, including a negative test that a
secondary key without `Identity.add_authorization` cannot issue them.

## 10. Limitations and honesty

- The exploit requires the victim's primary key to grant the attacker's secondary key the
  `Identity.add_authorization` permission. If that permission is never granted, the path is
  not reachable. The report does not claim this is a default configuration.
- The PoC runs in the runtime test harness (`polymesh-runtime-tests`), not on a live
  mainnet/testnet node. It exercises the same pallet code and the same permission check a
  live extrinsic uses.
- The test uses the repository's `add_secondary_key_with_perms` helper, which calls
  `Identity::add_auth` directly for setup. The exploit itself calls the real
  `Identity::add_authorization` entry point with the real call metadata.
- No mainnet state, funds, or users were touched. No transaction was submitted.
- The finding has not been reviewed by an independent model or a second human. The
  independent-review step is still open.
- The audit reports in `audit/` were searched for duplicates: the Hashlock v8.0.0 report's
  finding list (H-01…L-11) does not include this issue; the v6 SRLabs report's
  `add_authorization` item is a weight/DoS issue, not a permission escalation; the v7 Hacken
  report covers contracts/staking and does not list it. This is not a guarantee of novelty.

## 11. Evidence

| Artifact | Path |
|---|---|
| This report | `findings/POLYMESH-BH-02/FINDING_BH-02.md` |
| PoC test source | `findings/POLYMESH-BH-02/SUBMISSION/04_poc_test.rs` |
| PoC patch | `findings/POLYMESH-BH-02/SUBMISSION/03_poc_tests.patch` |
| Test log | `findings/POLYMESH-BH-02/evidence/bh02_test.log` |
| Reproduction notes | `findings/POLYMESH-BH-02/SUBMISSION/05_REPRODUCTION.md` |
| Source references | `findings/POLYMESH-BH-02/SUBMISSION/07_SOURCE_REFERENCES.md` |
| Scope/eligibility notes | `findings/POLYMESH-BH-02/SUBMISSION/06_SCOPE_AND_ELIGIBILITY.md` |
| Audit dedupe notes | `findings/POLYMESH-BH-02/SUBMISSION/08_AUDIT_DEDUPE.md` |
| Email draft | `findings/POLYMESH-BH-02/SUBMISSION/01_EMAIL.txt` |

## 12. Disclosure status

Not disclosed. No email, issue, pull request, or bounty submission has been sent. The
operator decides whether and when to submit. The Polymesh self-hosted program's published
channel is `bugbounty@polymesh.network`; the email draft is prepared but unsent.
