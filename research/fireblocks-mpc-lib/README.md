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
- `mta_proof_mutation_test.cpp` — mutates a malicious peer's serialized
  `mta_range_zkp` (length header, per-field byte flips, truncation, extension,
  random multi-byte corruption) and drives the honest party's `mta_verify`.
- `mpc001_setup_reachability_test.cpp` — drives the real CMP setup protocol
  against a malicious peer that commits to a malformed Paillier key, closing the
  MPC-001 reachability gap end to end.

To run, copy the files into `test/cosigner/` of an mpc-lib checkout, add them
to `test/cosigner/CMakeLists.txt`, and build `cosigner_test`:

```bash
./build/test/cosigner/cosigner_test cmp_ecdsa_attacks
./build/test/cosigner/cosigner_test deserializer_malformed_input
./build/test/cosigner/cosigner_test mta_range_zkp_proof_mutation
./build/test/cosigner/cosigner_test mpc001_setup_reachability
# memory-safety pass:
ASAN_OPTIONS=detect_leaks=1 ./build-asan/test/cosigner/cosigner_test cmp_ecdsa_attacks
```

## Result (2026-11-10) — no production vulnerability; one debug-build-only abort (MPC-001)

- `cmp_ecdsa_attacks`: 54 assertions pass. All 17 malformed peer-response and
  all 10 malformed peer-request corruptions are cleanly rejected with a
  `cosigner_exception`. No crash, no hang.
- `deserializer_malformed_input`: 39 assertions pass in the default (NDEBUG)
  build. No out-of-bounds read and no leak across the corruption corpora.
- ASAN/LSAN sweep across the full `cosigner_test` suite (`cmp_ecdsa`,
  `cmp_offline_ecdsa`, `asymmetric_eddsa`, `eddsa`, `eddsa_threshold`,
  `bam_ecdsa`, `bam_ecdsa_attacks`, `bam_ecdsa_correctness`,
  `bam_ecdsa_nonce_uniqueness`, `frost_attacks`, `frost_nonce_uniqueness`,
  `frost_tenant_id`, `setup`, `add_user`, `upgrade_key_to_cmp`): clean.
- Only UBSan notes are benign misaligned loads/stores
  (`ed25519_algebra.c:74-77`, `ring_pedersen.c:278,290`,
  `damgard_fujisaki.c:692`); these are not findings without a behavioural PoC.

### MPC-001 (added 2026-11-10) — peer key length prefix aborts an assert-enabled co-signer

The fuzz corpus above did **not** vary the 4-byte length prefix, so it missed a
boundary the deserializers assert on. Three peer-input deserializers end with
`assert(bytes_consumed == buffer_len)`:

- `paillier_public_key_deserialize` — `paillier.c:417`
- `ring_pedersen_public_deserialize` — `ring_pedersen.c:372`
- `paillier_commitment_public_key_deserialize` — `paillier_commitment.c:539`

A peer that declares its key one byte short, or appends a trailing byte, makes
the parse succeed and the assertion fail. Assert-enabled builds (Debug; and any
non-Debug build without `-DNDEBUG`) abort with `SIGABRT`; an `NDEBUG` build
accepts the same input with no crash. This is a **debug-build-only denial of
service on a peer-controlled parse path**, not a memory-safety bug — no OOB
access, no disclosure. PoC: `poc/malformed_length_prefix_poc.c`; regression
sections in `cmp_deserializer_fuzz_test.cpp`.

Reachability is now demonstrated end to end (2026-11-10) by
`mpc001_setup_reachability_test.cpp`, which drives the real CMP setup
(`generate_setup_commitments` → `store_setup_commitments` →
`generate_setup_proofs`) with a malicious peer. The setup commitment is a plain
SHA-256 commitment, so a malicious peer can commit to whatever key bytes it
later sends; it recomputes its own commitment and `ack` over the tampered key,
the honest party's commitment and ack checks pass, and the malformed key reaches
`deserialize_auxiliary_keys` — the honest party logs `paillier public key from
player 2 size 2040, is smaller than the minimum key size 2048`. In the
production (`NDEBUG`) build the honest party rejects with a
`cosigner_exception` (no crash); in the assert-enabled build the same path
aborts on `paillier.c:417`. The finding remains a debug-build-only abort with no
production impact, so it stays classified below a bounty submission.

The fix is to replace the debug-only assertion with a real bounds check that
rejects `buffer_len != parsed_len` in every build.

Why the CMP path resists the *other* corruptions: `mta_verify` checks
`response.size() == sig_data.size()` and `ack_mta_request` checks
`requests[i].size() == count`, so both peer-controlled vector lengths are
guarded before indexing; a peer's `mta.commitment` is validated downstream
during response verification rather than at `mta_response`.

### MTA range-proof peer length — hypothesis DISPROVEN (2026-11-10)

Hypothesis: `deserialize_mta_range_zkp` (`mta.cpp`) trusts a peer-supplied
length inconsistently with its internally computed expected size. Investigated
with `mta_proof_mutation_test.cpp`: the deserializer's first statement is an
exact-length guard
`buff.size() != exponent_zkpok_serialized_size(...) → throw`, so a length the
peer does not control is enforced before any field is read. 649 mutation cases
(length header, per-field byte flips, truncation sweep, extension, random
multi-byte corruption) run through the honest party's `mta_verify`; every case
is cleanly rejected with no crash and no silent acceptance in the NDEBUG,
ASAN+UBSAN (RelWithDebInfo), and Debug+ASAN builds. No inconsistency found;
hypothesis recorded as `FALSE_POSITIVE`.
