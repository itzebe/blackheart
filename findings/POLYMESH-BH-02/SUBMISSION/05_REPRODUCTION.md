# POLYMESH-BH-02 — Reproduction

## Environment

- `polymesh-node` at commit `5823de6d7c640934d2a1520144aa414c361a5cc8` (`5823de6`,
  `develop`).
- Rust toolchain used by the project (the prepared workspace used
  `/workspace/build/cargo/bin/cargo` with `RUSTUP_HOME=/workspace/build/rustup`).
- No network, node, or credentials are required. The test runs in the repository's
  `polymesh-runtime-tests` harness.

## Steps

1. From the repository root, apply the PoC patch:

   ```bash
   git apply SUBMISSION/03_poc_tests.patch
   ```

   If the patch does not apply because the file has moved, append
   `SUBMISSION/04_poc_test.rs` to `pallets/runtime/tests/src/identity_test.rs`
   instead.

2. Run the two tests:

   ```bash
   export CARGO_HOME=/workspace/build/cargo
   export RUSTUP_HOME=/workspace/build/rustup
   export PATH=/workspace/build/cargo/bin:$PATH

   SKIP_WASM_BUILD=1 cargo test -p polymesh-runtime-tests --locked --lib -- \
     secondary_key_ --nocapture
   ```

3. Expected result:

   ```
   running 11 tests
   test identity_test::secondary_key_can_rotate_primary_key ... ok
   test identity_test::secondary_key_can_grant_full_permissions ... ok
   test identity_test::only_primary_key_can_add_secondary_key_permissions ... ok
   ...
   test result: ok. 11 passed; 0 failed; ...
   ```

   The first two tests are the PoC. The third is the pre-existing test that shows
   the direct key-management path is primary-only.

## What the tests do

### `secondary_key_can_grant_full_permissions`

1. Creates Alice's identity and adds Bob as a secondary key with only
   `Identity.add_authorization`.
2. Bob calls the real `Identity.add_authorization` entry point with
   `JoinIdentity(Permissions::default())` targeting Charlie. The call is wrapped
   in `with_call_metadata` so the permission check sees the real
   `Identity.add_authorization` call metadata.
3. Charlie accepts with `join_identity_as_key`.
4. The test asserts Charlie's permissions are `Permissions::default()` (full).

### `secondary_key_can_rotate_primary_key`

1. Same setup: Bob has only `Identity.add_authorization`.
2. Bob creates `RotatePrimaryKeyToSecondary(Permissions::empty())` for Charlie.
3. Charlie accepts with `rotate_primary_key_to_secondary`.
4. The test asserts `Identity::get_primary_key(alice.did) == charlie.acc()`.

## Cleanup

```bash
git apply -R SUBMISSION/03_poc_tests.patch
```

or remove the appended tests from `pallets/runtime/tests/src/identity_test.rs`.

## Fresh clean-clone reproduction (2026-11-30)

The PoC was re-run on a fresh clone of the public repository, not only on the workspace where
it was written:

```bash
git init polymesh-node
cd polymesh-node
git remote add origin https://github.com/PolymeshAssociation/Polymesh.git
git fetch --depth=1 origin 5823de6d7c640934d2a1520144aa414c361a5cc8
git checkout FETCH_HEAD
git apply /path/to/03_poc_tests.patch

docker run --rm \
  -v "$PWD":/work \
  -v /path/to/POLYMESH-BH-02:/bh02:ro \
  -v /path/to/target:/target \
  -w /work rust:latest bash -lc '
    apt-get update && apt-get install -y --no-install-recommends \
      clang libclang-dev protobuf-compiler cmake pkg-config libssl-dev git
    export SKIP_WASM_BUILD=1 CARGO_TARGET_DIR=/target
    cargo test -p polymesh-runtime-tests --locked --lib -- secondary_key_ --nocapture
  '
```

Result: cold build `Finished ... in 8m 22s`, `11 passed; 0 failed; 686 filtered out`.
Full log: `evidence/bh02_fresh_repro.log`.

### Latest published release: v8.2.1

```bash
git worktree add --detach /workspace/polymesh-v821 v8.2.1
cd /workspace/polymesh-v821
git apply /path/to/03_poc_tests.patch

SKIP_WASM_BUILD=1 CARGO_TARGET_DIR=/target \
  cargo test -p polymesh-runtime-tests --locked --lib -- \
  secondary_key_ --nocapture
```

Result: `11 passed; 0 failed; 686 filtered out`. The rebuild was incremental (1m 34s) because
the target cache was reused; `v8.2.1` has the same `base_add_authorization`,
`base_rotate_primary_key_to_secondary` and `common_rotate_primary_key`. Full log:
`evidence/bh02_v821_repro.log`.

## Notes

- The PoC uses the repository's `add_secondary_key_with_perms` helper for setup.
  That helper calls `Identity::add_auth` directly; it is only used to place Bob in
  the restricted permission state. The exploit itself goes through the real
  `Identity::add_authorization` extrinsic entry point.
- The test runtime is the same runtime used by the repository's integration
  tests. It is not a mock of the identity pallet.
- The exploit does not require a live chain. It is a logic flaw in the pallet.
