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
- `asymmetric_eddsa_attacks_test.cpp` — drives an honest **server** of the
  asymmetric (additive) EdDSA path with adversarially corrupted **client**
  messages: a corrupted `R` that does not match the client's stored commitment,
  a forged scalar `s`, a wrong partial-signature count, a non-client sender id,
  and an unknown sender id. The upstream suite has attack cases for BAM, FROST
  and CMP but none for this path.

To run, copy the files into `test/cosigner/` of an mpc-lib checkout, add them
to `test/cosigner/CMakeLists.txt`, and build `cosigner_test`:

```bash
./build/test/cosigner/cosigner_test cmp_ecdsa_attacks
./build/test/cosigner/cosigner_test deserializer_malformed_input
./build/test/cosigner/cosigner_test asymmetric_eddsa_attacks
# memory-safety pass:
ASAN_OPTIONS=detect_leaks=1 ./build-asan/test/cosigner/cosigner_test cmp_ecdsa_attacks
```

### Building the target (this environment, 2026-11-10)

The CMake build requires **static OpenSSL** (the ed25519 code calls internal
symbols `x25519_fe51_mul` / `x25519_fe64_sqr` that are only exported from
`libcrypto.a`) and a **PIC** `libz.a` (static OpenSSL links zlib). The distro
`libz.a` is non-PIC, so build one:

```bash
sudo apt-get install -y cmake libssl-dev zlib1g-dev libzstd-dev uuid-dev libsecp256k1-dev build-essential
curl -sSL https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.gz | tar xz
cd zlib-1.3.1 && ./configure --static --prefix=/usr/local && make CFLAGS="-O2 -fPIC" && sudo make install
cd /path/to/mpc-lib && cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j"$(nproc)"
```

The upstream `CMakeLists.txt` already sets `OPENSSL_USE_STATIC_LIBS TRUE`; the
PIC zlib in `/usr/local/lib` is found automatically.

## Result (2026-11-10) — no confirmed vulnerability

- `cmp_ecdsa_attacks`: 54 assertions pass. All 17 malformed peer-response and
  all 10 malformed peer-request corruptions are cleanly rejected with a
  `cosigner_exception`. No crash, no hang.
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

## Asymmetric EdDSA (2026-11-10) — no confirmed vulnerability

`asymmetric_eddsa_attacks`: **160 assertions pass**. Every malformed-client case
is rejected with a `cosigner_exception`; the honest server neither crashes nor
produces a signature:

| Attack | Rejected by |
|---|---|
| `R` not matching the client's stored commitment | `verify_commit_to_r` in `broadcast_si` |
| forged partial scalar `s` | `verify_client_s` (algebraic check `[s]G == R + [h](X2+ΔG)`) |
| wrong partial-signature count | `partial_sigs.size() != data.sig_data.size()` |
| sender id that is not a client | `_service.is_client_id(sender)` |
| sender id not in the signers list | `data.signers_ids.find(sender)` |

Why this path resists these inputs: for `n == 2` the honest server recomputes
`R = R_server + R_client` and verifies the client's commitment to `R_client`
against the value the client committed to during presigning (`verify_commit_to_r`
binds `key_id, index, player_id, R`); the partial scalar is then checked with the
Schnorr-style equation `[s]G = R + [h](client_public_share + ΔG)`, so a forged
`s` or a substituted `R` cannot pass. The commit-then-reveal binding plus the
algebraic check together enforce the §1.2.2 unforgeability guarantee for the
honest server against a malicious client.

**Note on scope of this harness.** These are *negative* results (the target
resists the attacks). They are recorded because they close a documented coverage
gap (asymmetric EdDSA had no attack tests) and because a future regression in
this path would now be caught. No vulnerability is claimed.
