# FRACTAL-06 — fix verification

Target: `fractal-bitcoin/stake-indexer` @ `f7f7c30f7e1dfdaa054cf83228c5e371614b2468`
Artefacts: `FRACTAL-06-fix.patch` (applies cleanly), `FRACTAL-06-regression_test.go`

## Before (unpatched)

`go test ./internal/component/pg/ -run TestProofOfProductionRequiresNoKey -v`

```
=== RUN   TestProofOfProductionRequiresNoKey
    zz_report_test.go:31: accepted indexer=2999999:7 txid=attacker-proof
    zz_report_test.go:31: accepted indexer=1761438:1 txid=producer-proof
--- PASS: TestProofOfProductionRequiresNoKey (0.00s)
```

Both proofs are valid for the same block. The non-producer's proof is computed
from public data with no key.

## After (patch applied)

`git apply FRACTAL-06-fix.patch` → `go build ./...` (ok) →
`go test ./internal/component/pg/ -run TestProofOfProductionRequires -v`

```
=== RUN   TestProofOfProductionRequiresProducerBinding
    zz_fix_regression_test.go:33: paid indexer=1761438:1 txid=producer-proof
    zz_fix_regression_test.go:39: fail-closed without producer: producer indexer id is required
--- PASS: TestProofOfProductionRequiresProducerBinding (0.00s)
```

One indexer paid, and only when the producer is known. `git apply --check` passes
against the pristine commit; the working tree was restored afterwards.

## What the patch does, and what it does not

It adds a producer parameter to `resolveStakeProofValidity` and drops every proof
whose `indexer_id` is not the block's producer. An unresolved producer is a hard
error rather than a silent payment.

It is illustrative, not final. The caller obligation it creates:

1. `resolveStakeProofValidityForReward` must resolve the producer for the block
   from the header's `CIndexerProof.hotPubKey` and pass it in. The staking service
   already talks to a node for inscription data, so `getblockheader` → `indexerProof`
   → `hotPubKey` is available; the mapping hotPubKey → indexer id must come from the
   registration record.
2. The non-producer path should write a dedicated `invalid_non_producer` verify
   status instead of leaving the row untouched, so the ledger stays explicable.
3. A format-level fix is stronger still (include the producer or `CIndexerProof` in
   the preimage), but it needs a FIP amendment; the service-side check closes the
   reward theft immediately without a consensus change.

## Why the reward path, not the node

The node already verifies cold-authorized production
(`src/validation.cpp:1963-2003`): chain id, proof presence, `blockTime <=
nAuthTimestamp`, cursor in range, PoW over `H(hotPubKey || header)`, cold Schnorr
over `(hotPubKey, nAuthTimestamp, nRangeStart, nRangeEnd)`, hot Schnorr over the
block hash. `IsIndexer()` is a version/chain-id flag and is not the authorization.

The reward engine never reads any of that. It re-derives a digest from public data
and pays everyone who matches it.
