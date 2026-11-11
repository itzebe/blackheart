# Fireblocks mpc-lib — CMP-ECDSA attack harnesses

Sanitized, reusable adversarial test sources for the CMP-ECDSA online signing
path of [`fireblocks/mpc-lib`](https://github.com/fireblocks/mpc-lib), produced
under the Fireblocks "MPC Managed Bug Bounty Engagement" (Bugcrowd). These are
the harnesses only; no target source or confidential program material is stored
here (the working clone lives under the git-ignored `research/private/`).

## What these are

The upstream suite ships purpose-built attack cases for BAM and FROST but none
for CMP-ECDSA. `SECURITY-MODEL.md` §4.3/§4.4 place "a malformed peer message
must not crash an honest co-signer or leak memory" in scope, so these harnesses
drive the honest party with adversarially corrupted peer messages.

- `cmp_ecdsa_attacks_test.cpp` — corrupts a malicious peer's MtA **responses**
  (consumed by `mta_verify`) and MtA **requests** (consumed by `mta_response`).
- `cmp_deserializer_fuzz_test.cpp` — feeds byte-level corruption, truncation and
  random corpora to the peer-controlled Paillier / Ring-Pedersen /
  Damgard-Fujisaki public-key deserializers.
- `eddsa_asymmetric_attacks_test.cpp` — drives the honest server of the
  asymmetric (client/server) EdDSA path, which upstream has no attack cases for,
  with corrupted client partial signatures (`broadcast_si`), including
  `R = ∞`, `R = 0xFF…`, `s = 0`, `s = 0xFF…`, and the non-canonical
  `s = L` (the ed25519 group order, a second valid encoding for the same value).

To run, copy the files into `test/cosigner/` of an mpc-lib checkout, add them
to `test/cosigner/CMakeLists.txt`, and build `cosigner_test`:

```bash
./build/test/cosigner/cosigner_test cmp_ecdsa_attacks
./build/test/cosigner/cosigner_test deserializer_malformed_input
./build/test/cosigner/cosigner_test eddsa_asymmetric_attacks
# memory-safety pass:
ASAN_OPTIONS=detect_leaks=1 ./build-asan/test/cosigner/cosigner_test cmp_ecdsa_attacks
ASAN_OPTIONS=detect_leaks=1 ./build-asan/test/cosigner/cosigner_test eddsa_asymmetric_attacks
```

## Result (2026-11-10) — no confirmed vulnerability

- `cmp_ecdsa_attacks`: 54 assertions pass. All 17 malformed peer-response and
  all 10 malformed peer-request corruptions are cleanly rejected with a
  `cosigner_exception`. No crash, no hang.
- `eddsa_asymmetric_attacks`: 35 assertions pass. All 9 corrupted client
  partial-signature cases (including the non-canonical `s = L`) are cleanly
  rejected by the honest server's `verify_client_s`. No crash, no silent
  acceptance. Clean under ASAN/LSAN.
- `deserializer_malformed_input`: 39 assertions pass. No out-of-bounds read and
  no leak across the corruption corpora.
- ASAN/LSAN sweep across the full `cosigner_test` suite (`cmp_ecdsa`,
  `cmp_offline_ecdsa`, `asymmetric_eddsa`, `eddsa`, `eddsa_threshold`,
  `bam_ecdsa`, `bam_ecdsa_attacks`, `bam_ecdsa_correctness`,
  `bam_ecdsa_nonce_uniqueness`, `frost_attacks`, `frost_nonce_uniqueness`,
  `frost_tenant_id`, `setup`, `add_user`, `upgrade_key_to_cmp`): clean.
- Only UBSan notes are benign misaligned loads/stores
  (`ed25519_algebra.c:74-77`, `ring_pedersen.c:278,290`,
  `damgard_fujisaki.c:692`); these are not findings without a behavioural PoC.

Why the CMP path resists these inputs: `mta_verify` checks
`response.size() == sig_data.size()` and `ack_mta_request` checks
`requests[i].size() == count`, so both peer-controlled vector lengths are
guarded before indexing; a peer's `mta.commitment` is validated downstream
during response verification rather than at `mta_response`.
