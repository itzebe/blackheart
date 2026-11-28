package pgdb

import "testing"

// Regression bar: a proof inscribed by a non-producing indexer for a real block
// must be rejected, and the block's reward must stay with its producer.
func TestProofOfProductionRequiresProducerBinding(t *testing.T) {
const (
producer = "1761438:1"
attacker = "2999999:7"
blockHash = "ecad53d1909aff3109175920faadd5427945cf" +
"aa0d8efc1be5cab88832b6e517"
stateHash = "00000000000000000000000000000000000000" +
"00000000000000000000000000"
)
proofs := []StakeProof{
{IndexerID: attacker, ProveBlockHeight: 2333511,
ProveDataHash: computeStakeProofHash(attacker, blockHash, stateHash),
TxID: "attacker-proof", Height: 2333520, TxIdx: 1},
{IndexerID: producer, ProveBlockHeight: 2333511,
ProveDataHash: computeStakeProofHash(producer, blockHash, stateHash),
TxID: "producer-proof", Height: 2333512, TxIdx: 2},
}

valid, _, err := resolveStakeProofValidity(proofs, blockHash, stateHash,
StakeProofValidityRules{}, producer)
if err != nil {
t.Fatalf("unexpected error: %v", err)
}
if len(valid) != 1 || valid[0].IndexerID != producer {
t.Fatalf("expected only the producer to be paid, got %d: %+v", len(valid), valid)
}
t.Logf("paid indexer=%s txid=%s", valid[0].IndexerID, valid[0].TxID)

if _, _, err := resolveStakeProofValidity(proofs, blockHash, stateHash,
StakeProofValidityRules{}); err == nil {
t.Fatal("expected fail-closed error when the producer cannot be resolved")
} else {
t.Logf("fail-closed without producer: %v", err)
}
}
