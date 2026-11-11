# MPC-001 — peer-controlled key length prefix aborts an assert-enabled co-signer

## Summary

Three peer-input deserializers read a length prefix from a caller-supplied
buffer and parse exactly that many bytes. The prefix is attacker-controlled: it
is part of the serialized public key a peer sends. After a *successful* parse
each function ends with an assertion that the bytes consumed equal the buffer
length:

- `paillier_public_key_deserialize` (`paillier.c:417`) — `assert(len == buffer_len);`
- `ring_pedersen_public_deserialize` (`ring_pedersen.c:372`) — `assert(buffer_len == len);`
- `paillier_commitment_public_key_deserialize` (`paillier_commitment.c:539`) — `assert(buffer_len == needed_len);`

A malicious peer can make the assertion fail two ways:

1. declare a length one byte short of the actual vector (the key is still
   ≥ `MIN_KEY_LEN_IN_BITS`, so the internal parse succeeds), or
2. append a trailing byte after a well-formed key.

The trailing byte(s) are silently ignored, so the only thing standing between
the malformed message and the abort is the assertion. With assertions enabled
the honest co-signer is killed by `SIGABRT`.

Reachability (source-confirmed):

- `paillier_public_key_deserialize` / `ring_pedersen_public_deserialize` — the
  bytes come from a peer's `setup_decommitment.paillier_public_key` /
  `.ring_pedersen_public_key` and reach the parsers via
  `cmp_setup_service::deserialize_auxiliary_keys` (CMP-ECDSA key generation).
- `paillier_commitment_public_key_deserialize` — reachable on the BAM-ECDSA
  client path (`bam_ecdsa_cosigner_client::verify_setup_proof`) from
  `server_setup_shared_data.paillier_commitment_pub`.

## Reproduction

`malformed_length_prefix_poc.c` is self-contained:

```bash
# from an mpc-lib checkout
gcc -I include -I <build>/src/common malformed_length_prefix_poc.c \
    -o poc -L <build>/src/common -lcosigner -lcrypto -lz
LD_LIBRARY_PATH=<build>/src/common ./poc
```

Against an assert-enabled build (exit 134 at the first assertion):

```
[paillier] real=132, declared n_len decremented -> deserialize
poc: .../paillier.c:417: paillier_public_key_deserialize: Assertion `len == buffer_len' failed.
Aborted (exit 134)
```

Against a build where `NDEBUG` is defined every input is *accepted*:

```
[paillier] real=132, declared n_len decremented -> deserialize
[paillier] survived, returned 0x...
[ring_pedersen] real=396, +1 trailing byte -> deserialize
[ring_pedersen] survived, returned 0x...
[paillier_commitment] real=388, +1 trailing byte -> deserialize
[paillier_commitment] survived, returned 0x...
ALL DESERIALIZERS SURVIVED (NDEBUG build)
exit=0
```

The regression sections added to `cmp_deserializer_fuzz_test.cpp`
("MPC-001 length-prefix short by one", "MPC-001 trailing byte after a valid
key") make the existing Catch2 harness reproduce the abort in a Debug build
(1 failure) and pass cleanly (51 assertions) in an NDEBUG build.

## Honest severity scoping

This is a **debug-build-only denial of service on a peer-controlled parse
path**, not a production memory-safety bug. Key facts:

- It requires an assert-enabled build. `src/common/CMakeLists.txt:72` adds
  `-DNDEBUG` for every non-`Debug` configuration, so a normal `Release` /
  `RelWithDebInfo` build compiles the assertion out and is unaffected. It does
  fire for a `Debug` build and for any configuration built without that flag
  (e.g. a bare `cmake ..` with no `CMAKE_BUILD_TYPE`, which upstream's own
  `README` build instructions produce).
- The only effect is process termination; there is no out-of-bounds access, no
  memory disclosure, and no key/secret extraction. The trailing bytes are
  dropped, and the parsed key is a normal, valid key.
- Reachability is confirmed by source inspection: the bytes come from a peer's
  `setup_decommitment` and reach `paillier_public_key_deserialize` via
  `cmp_setup_service::deserialize_auxiliary_keys`. A full end-to-end drive of
  the setup protocol with a crafted `setup_decommitment` is *not* demonstrated
  here (the class is trivially reachable at the function boundary and the abort
  is reproduced directly), so the finding is classified NEEDS_MORE_EVIDENCE for
  bounty purposes rather than CONFIRMED.

The fix is to replace the debug-only assertion with a real bounds check
(reject `buffer_len != len` with a normal error return), so malformed peer input
is rejected deterministically in every build.
