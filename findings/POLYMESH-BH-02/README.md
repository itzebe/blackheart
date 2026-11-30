# POLYMESH-BH-02 — package index

**Status:** PROVEN in the runtime test harness; NOT disclosed.
**Finding:** A secondary key holding only `Identity.add_authorization` can issue a
`RotatePrimaryKeyToSecondary` authorization for an attacker key. The attacker becomes the
primary key of the victim identity; the legitimate primary key is demoted. The same permission
can add a `JoinIdentity(Permissions::default())` full-permission key.

## Read in this order

| Path | What it is |
|---|---|
| `BUNDLE.md` | Everything below in one file |
| `FINDING_BH-02.md` | The finding: summary, impact, root cause, PoC, remediation, limits |
| `SUBMISSION/01_EMAIL.txt` | Submission email draft (unsent) |
| `SUBMISSION/02_TECHNICAL_REPORT.md` | Same as the finding report, submission copy |
| `SUBMISSION/03_poc_tests.patch` | `git diff` that appends the two PoC tests |
| `SUBMISSION/04_poc_test.rs` | The two PoC tests as source |
| `SUBMISSION/05_REPRODUCTION.md` | Exact commands and expected output |
| `SUBMISSION/06_SCOPE_AND_ELIGIBILITY.md` | Scope, prerequisite, severity discussion, eligibility |
| `SUBMISSION/07_SOURCE_REFERENCES.md` | Source excerpts and line references |
| `SUBMISSION/08_AUDIT_DEDUPE.md` | Audit-report search notes |
| `SUBMISSION/BH-02_SUBMISSION.pdf` | Single-file PDF with every attachment (27 pages) |
| `download/POLYMESH-BH-02.pdf` | Local serving copy of the PDF (not tracked; same bytes as the SUBMISSION PDF) |
| `evidence/bh02_test.log` | First test run output |
| `evidence/bh02_fresh_repro.log` | Fresh clean-clone reproduction: cold build 8m22s, 11 passed |
| `evidence/bh02_v821_repro.log` | Reproduction on latest published release v8.2.1: 11 passed |

## Quick reproduction

```bash
git apply findings/POLYMESH-BH-02/SUBMISSION/03_poc_tests.patch
export CARGO_HOME=/workspace/build/cargo
export RUSTUP_HOME=/workspace/build/rustup
export PATH=/workspace/build/cargo/bin:$PATH
SKIP_WASM_BUILD=1 cargo test -p polymesh-runtime-tests --locked --lib -- \
  secondary_key_ --nocapture
```

Expected: `secondary_key_can_rotate_primary_key` and
`secondary_key_can_grant_full_permissions` pass, alongside the pre-existing
`only_primary_key_can_add_secondary_key_permissions`.

## Do not

- Do not send the email without the operator's decision.
- Do not claim mainnet/testnet testing; the PoC is a unit test.
- Do not claim the issue is novel beyond the audit reports searched.
- Do not present the prerequisite (a secondary key with `Identity.add_authorization`) as a
  default configuration.
