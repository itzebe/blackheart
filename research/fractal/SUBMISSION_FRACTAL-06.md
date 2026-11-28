**Subject:** Security report — FIP-101 index-mining reward: "proof of production" is a public hash; any registered indexer can collect any block's reward

**To:** security@fractalbitcoin.io

**Category:** Security Risks in the Fractal Bitcoin Protocol (proof / staking / reward logic)

**Suggested severity:** High

---

**Disclosure:** this report was drafted with an AI research agent (OpenHands) working under my direction. The code review, the proof of concept and the live figures below were produced and verified in that session, and every claim is reproducible from the artefacts referenced in section 4.

## 1. Summary

The FIP-101 reward engine decides who is paid for an indexer block by checking a *commitment to public data*, not a proof of production. `prove_data_hash` is

```
sha256( lower(indexer_id) ":" lower(block_hash) ":" lower(state_hash) )
```

All three inputs are public and `indexer_id` is chosen by whoever submits the proof. The reward engine then credits **every** indexer holding a valid proof for that height, splitting the block reward across them by stake. Consequently a registered indexer that has never produced a block earns the same stake-weighted return as the indexer that produced it, and the producer of each block is diluted to its own stake share of that block's reward.

The node does enforce cold-authorised production — the 168-byte `CIndexerProof` in the header carries `hotPubKey`, `nAuthTimestamp`, `nRangeStart/End`, `coldSignature` and `hotSignature`, and `CheckProofOfWork` verifies both Schnorr signatures (FIP-101 technical notes, steps 6–7). The reward engine never reads that proof, so none of it constrains who gets paid.

## 2. Affected components

- Repository: `https://github.com/fractal-bitcoin/stake-indexer` at commit `f7f7c30f7e1dfdaa054cf83228c5e371614b2468` (2026-11-27).
  - `internal/component/pg/stake_proofs.go:341` — `computeStakeProofHash`
  - `internal/exec/manager/handler_protocol.go:104` — `handleProofTx`, `buildStakeProofAtHeight`
  - `internal/exec/manager/handler_reward.go:346,375` — `resolveStakeProofValidityForReward`, `resolveRewardStakePercentByIndexer`
  - `internal/component/pg/stake_proofs.go:79` — `ListStakeProofByProveHeight` (no producer filter)
  - `internal/parser/protocol/fip101_parser.go:509` — `FIP_101_PROVE_STAKE` is a 6-field record; it carries no signature
- Live service: `https://index-staking.fractalbitcoin.io` (`/api/indexers/by-id/<id>`, read-only), observed at height 2,333,524 on 2026-11-28.
- Specification: FIP-101 (`fip-101.md` §4 "Validity and Verification"; technical notes §"Indexer Proof Structure", §"Validation Rules").

I cannot attest that the deployed build matches the open-source commit above — I had no access to the deployment. The open-source code is where the defect is; the live counters in section 4 behave exactly as that code predicts.

## 3. Impact

Every indexer block reward is allocated to a set of provers rather than to the block's producer:

- The producer of block B is paid only its stake share of B's reward, because indexers that did not produce B also prove B.
- An indexer that runs no node and produces nothing earns the same return per staked FB as the one producing every block, so production earns nothing.
- The reward ledger has allocated 2,674,162.67 FB this way to date against 12,659,717.11 FB staked - an average of 14.1 FB per indexer block across the whole emission schedule.
- The 1:1:1 consensus change exists to fund indexing infrastructure; as implemented, the reward path does not pay for it, so the incentive to keep producing is removed.

This is not a direct transfer of another user's coins, and I am not claiming otherwise. It is an access-control failure in the reward ledger of exactly the kind the program lists under "Security failures in proof, staking, penalty, or reward logic" and "Indexing errors that result in an incorrect asset state or settlement".

## 4. Reproduction

### 4.1 Against the shipped validator (deterministic, no chain, no funds, no keys)

Place the following file at `internal/component/pg/zz_report_test.go` and run
`go test ./internal/component/pg/ -run TestProofOfProductionRequiresNoKey -v`.

```go
package pgdb

import "testing"

func TestProofOfProductionRequiresNoKey(t *testing.T) {
	const (
		producerIndexerID = "1761438:1"
		attackerIndexerID = "2999999:7" // a label used only in this test; never inscribed anywhere
		blockHash         = "ecad53d1909aff3109175920faadd5427945cfaa0d8efc1be5cab88832b6e517"
		stateHash         = "0000000000000000000000000000000000000000000000000000000000000000"
	)
	forged := computeStakeProofHash(attackerIndexerID, blockHash, stateHash) // public data only
	proofs := []StakeProof{
		{IndexerID: attackerIndexerID, ProveBlockHeight: 2333511, ProveDataHash: forged,
			TxID: "attacker-proof", Height: 2333520, TxIdx: 1},
		{IndexerID: producerIndexerID, ProveBlockHeight: 2333511,
			ProveDataHash: computeStakeProofHash(producerIndexerID, blockHash, stateHash),
			TxID: "producer-proof", Height: 2333512, TxIdx: 2},
	}
	valid, _, err := resolveStakeProofValidity(proofs, blockHash, stateHash, StakeProofValidityRules{})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range valid {
		t.Logf("accepted indexer=%s txid=%s", p.IndexerID, p.TxID)
	}
	if len(valid) != 2 {
		t.Fatalf("expected both proofs accepted, got %d", len(valid))
	}
}
```

Observed output:

```
=== RUN   TestProofOfProductionRequiresNoKey
    zz_report_test.go:25: accepted indexer=2999999:7 txid=attacker-proof
    zz_report_test.go:25: accepted indexer=1761438:1 txid=producer-proof
--- PASS: TestProofOfProductionRequiresNoKey (0.00s)
```

The fabricated proof reaches `verify_status = 1` (VALID) with no signature, no registration of that id in the test, and no block production. `handleProofTx` additionally requires only that the indexer id is already registered — which anyone can do with a `register` inscription, which has no authorization check either.

### 4.2 Live corroboration (read-only GET requests; no transaction, no address of mine, no funds)

`curl -s https://index-staking.fractalbitcoin.io/api/indexers/by-id/1761438:1`

The service's own per-indexer counters (2026-11-28):

| indexer | stake share | valid proofs | reward blocks | pass rate | allocated |
|---|---|---|---|---|---|
| 1761438:1 | 61.58 % | 188,453.9 | 189,659 | 0.9936 | 1,854,288 FB |
| 1842346:1 | 19.16 % | 162,592.4 | 163,376 | 0.9952 | 568,572 FB |
| 1851552:554 | 15.61 % | 154,626.6 | 167,954 | 0.9206 | 198,475 FB |
| 1989483:11 | 1.75 % | 113,661.1 | 114,320 | 0.9942 | 17,271 FB |

Exactly one indexer produces each indexer block, and there have been ~189.8k of them since height 1,764,000. These four indexers alone report 635,309 proof–block pairs across those blocks — an average of ~3.35 indexers holding valid proofs for the same block. The allocation shares track stake (69.3 / 21.3 / 7.4 / 0.65 % against 61.6 / 19.2 / 15.6 / 1.75 % stake), not production.

`curl -s https://index-staking.fractalbitcoin.io/api/indexers/1761438%3A1/proofs?start=0&limit=5` returns `"total": 193606` proofs for a single indexer, against ~189.8k indexer blocks in existence.

## 5. Suggested fix

Bind the accepted proof to production. Either:

1. include the producing indexer id (or the header's `CIndexerProof`) in `prove_data_hash`, and require `indexer_id == producing indexer` for that height; or
2. verify the cold Schnorr signature over `(hotPubKey, nAuthTimestamp, nRangeStart, nRangeEnd)` from the block header, and pay only the indexer whose `hotPubKey` produced that block.

Also worth closing independently: the `register` op has no authorization check (`handler_protocol.go:27`), and the `prove` op has no payer or signature check at all.

Regression bar: a proof inscribed by a non-producing indexer for a real block must be rejected, and a block's allocation must be assigned to exactly one producing indexer.

## 6. Conduct

- No mainnet transaction was created; no inscription, no stake, no claim, and no `/tx/push` call was made. The only mainnet-visible activity in this research was read-only `GET` requests against public endpoints.
- No third-party address, key or funds were used. The fabricated indexer id in the test exists only as a string in a local unit test.
- No denial of service, no load testing; requests were paced and minimal.
- I have two materially different observations from the same research (a CORS policy on the claim endpoint, and a treasury-versus-claimed reconciliation gap). They are unrelated to this issue and I will file them separately if you want them.
- I am happy to provide the full research notes, the raw responses, or a runnable test module, and to hold disclosure while you investigate. Please tell me the contact and timeline you prefer for follow-up.

**Researcher:** <name / handle>
**Contact:** <email>
**PGP:** <fingerprint, optional>
**Date:** 2026-11-28
