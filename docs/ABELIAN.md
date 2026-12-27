# Abelian — Go deserialization/verification rules and a transfer soundness harness

Abelian is a post-quantum Go chain: `abec` (node), `pqringctx` (ring-confidential
transactions) and `pqringct`. Its attack surface is Go code, which BLACKHEART's
deep engines (statespace, certifier, pipeline, hunt) do not model. This page
records what was added to raise the *lead* depth for Go and the soundness check
that was built and run against the real library. It adds no search engine.

A flag is a lead, never a finding. The one executable defect this work is
anchored on (an unbounded VarInt handed to `make`) is a public duplicate
(`pqringctx` PR #6); nothing here is a submission.

## 1. The Go deserialization / verification rules

Added to `blackheart/ingest/golang_flags.py`; each fires on the vulnerable
function and stays silent on its guarded twin (`tests/test_golang_abelian_classes.py`).

| rule | category | severity | class it encodes | guarded twin |
|---|---|---|---|---|
| `go-unbounded-varint-make` | denial-of-service | high | a length decoded from the wire is passed straight to `make`, so a crafted length panics (`makeslice: len out of range`) or forces a multi-GB allocation | a bound check (`if count > MaxAllowedSliceLen`) before the `make` |
| `go-length-dispatched-deserialize` | state-inconsistency | medium | the concrete type is chosen by comparing the input length to a serialized size, with no type tag, so two layouts that share a length are ambiguous | a type-tag read (`ReadByte`) before the length dispatch |
| `go-ignored-deserialize-error` | state-inconsistency | medium | a deserialization error is discarded, so a malformed blob is used as if it parsed | the error is checked |
| `go-unchecked-verify-return` | access-control | high | a signature/proof verification result is discarded, so an invalid input is accepted | the result gates acceptance |

The Go scanner also gained `_find_body_brace` (`blackheart/ingest/golang.py`): a
return type carrying `interface{}` or `struct{...}` used to be read as the empty
body, so the real body was never scanned. Real Go code uses `interface{}`
constantly; the regression is pinned in `tests/test_golang_abelian_classes.py`.

## 2. Transfer soundness harness (Action 2)

`harnesses/abelian-soundness/` generates a **valid** MLP transfer transaction
with the package's own test helpers, applies one targeted tamper at a time, and
asserts `TransferTxMLPVerify` rejects it. `run.py` copies the `pqringctx` tree to
a temporary directory and drops an in-package Go test in (so it can read the
unexported fields); the source is never modified. The pytest wrapper
(`tests/test_abelian_soundness.py`) skips when the Go toolchain or a built
`liboqs` is absent — a skip is not a pass.

Measured against `pqringctx@a5290eb` (all four tampers **rejected**):

```
REJECTED "vPublic+1": TransferTxMLPSanityCheck: trTx.txWitness.vPublic != vPublic
REJECTED "vPublic-1": TransferTxMLPSanityCheck: trTx.txWitness.vPublic != vPublic
REJECTED "serialNumber[0]^=0xff": the computed serialNumber is different
REJECTED "swapRingMembers": elrSignatureMLPVerify: the computed final seed_ch's 0 position is not as expected
SOUNDNESS OK: every tampered transfer transaction was rejected
```

Honest limit: four mutations are not a proof of the balance proof / ELRS / PRP
constructions. They show the verifier binds `vPublic`, the serial number and the
ring order. A proof-level soundness review is still a multi-week cryptographic
task.

## 3. PR #6 bypass check (Action 3)

`go-unbounded-varint-make` is the bypass detector: it flags *any* `make([]T, n)`
where `n` is a decoded VarInt with no bound. A bypass of `readVarIntBounded` that
re-introduces the unbounded shape is caught again. Re-run the rule after PR #6
merges to confirm the bound is complete.

## 4. Wallet trust boundary (Action 4)

A wallet that trusts a node-supplied proof or signature without checking it is
the `go-unchecked-verify-return` shape: the `Verify`/`Validate` result is
discarded, so an invalid input is accepted. Review method: follow every
`Verify`/`Validate` in the wallet's transaction-acceptance path and confirm the
result gates acceptance. The wallet (`abewalletmlp`) was not fetched in this
pass; the rule is the reusable check for it.

## What this does and does not do

- It raises Go *lead* depth (four rules, guarded twins) and fixes a real scanner
  defect (`interface{}` return types). It does **not** make Go an executable
  model; `language-breadth` stays level 2 (`blackheart capability --rank`).
- It proves the transfer verifier rejects four tampering classes; it does not
  prove the proof system sound.
- It found no novel payable vulnerability. The unbounded-allocation defect is the
  public PR #6 duplicate; the formal gate returns `C_VALID_NOT_PAYABLE`.

## 5. A reproduced node DoS: `MsgSimplifiedBlock.AbeDecode` unbounded `txCount`

`harnesses/abelian-simplifiedblock/` (an external module that `replace`s abec) calls
`wire.MsgSimplifiedBlock.AbeDecode` with `txCount = 2^50`; the standalone process dies with
`runtime error: makeslice: len out of range`. `MsgBlockAbe.BtcDecode` and
`MsgPrunedBlock.BtcDecode` enforce `maxTxPerBlockAbe`; `MsgSimplifiedBlock` does not.

Reached via the authenticated `submitsimplifiedblock` RPC. Against a live isolated `abecd`
v3.3.0 (simnet, no peers) the `2^50` panic is **recovered by `net/http`** (the node survives; the
RPC fails), so the fatal path is the **OOM**: a `txCount` under `maxAlloc` but whose `32*txCount`
exceeds RAM (e.g. `2^40` -> 32 TB) triggers a fatal out-of-memory kill. The formal gate returns
`B_POTENTIALLY_PAYABLE`, `NOVEL` (not in abec PR #6/#9); the only blocker is independent
reproduction. It is privilege-gated (RPC auth), so Medium/Low, not Critical.

## 6. P2P txo-parser fuzz: no panic on correctly-sized scripts

`harnesses/abelian-txofuzz/` fuzzes the P2P-reachable transaction-output parser: on every incoming
transaction `blockchain.CheckTransactionSanityAbe` calls `abecryptox.GetTxoPrivacyLevel` ->
`pqringctxapi.DeserializeTxo(pp, TxoScript)`. `DeserializeTxoMLP` rejects a wrong total length, so
the fuzzer feeds **correctly-sized** random scripts (the three valid sizes) and classifies panics.

Measured: **4000 iterations, 0 known (makeslice/OOM), 0 novel panics** — the parser validates before
allocating and returns errors on malformed content. No unauthenticated P2P node crash found here.

### Live, contained fatal-OOM crash (2026-12-16)

Reproduced on `abecd` 3.3.0 (simnet, no peers), with the node run under an address-space cap so only
the node dies (`prlimit --as=4294967296 -- abecd --simnet ...`). A single authenticated
`submitsimplifiedblock` with `txCount = 2^33` (a **canonical** 0xff varint > 2^32; a non-canonical
encoding like `2^28` is rejected by `ReadVarInt` before the allocation) makes the node die:

```
runtime: out of memory: cannot allocate 274877906944-byte block
fatal error: out of memory
... wire.(*MsgSimplifiedBlock).AbeDecode ... wire/msgblock.go:238
```

A fatal `throw`, not a recoverable `net/http` panic — a real node crash from one RPC call.
