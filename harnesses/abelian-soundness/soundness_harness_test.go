package pqringctx

// Soundness mutation harness for the MLP transfer path.
//
// It generates a *valid* transfer transaction with the package's own test
// helpers, then applies one targeted tamper at a time and asserts that
// TransferTxMLPVerify rejects the result. An accepted tamper is a soundness
// failure: the verifier would let value move on a transaction it did not
// actually authorise.
//
// Each mutation declares a precondition and is SKIPPED (never counted as a
// pass) when the freshly generated transaction does not exercise it — the
// original swapRingMembers silently no-op'd whenever the first input's ring had
// a single member, which read as an accepted tamper. Selecting a genuine
// multi-member ring and refusing to run on a no-op is what makes the result
// trustworthy.
//
// This file is not part of the pqringctx tree. `run.py` copies the tree to a
// temporary directory, drops this file into the package (so it can read the
// unexported fields), and runs it with `go test`.

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"
)

func zzCmtPtr(txo TxoMLP) **ValueCommitment {
	switch v := txo.(type) {
	case *TxoRCTPre:
		return &v.valueCommitment
	case *TxoRCT:
		return &v.valueCommitment
	}
	return nil
}

// zzRingInputWithTwoDistinct returns the index of the first ring input whose
// ring has at least two members and whose first two members differ.
func zzRingInputWithTwoDistinct(tx *TransferTxMLP) (int, bool) {
	for k := 0; k < len(tx.txInputs); k++ {
		l := tx.txInputs[k].lgrTxoList
		if len(l) > 1 {
			a, errA := pp.SerializeLgrTxoMLP(l[0])
			b, errB := pp.SerializeLgrTxoMLP(l[1])
			if errA == nil && errB == nil && !bytes.Equal(a, b) {
				return k, true
			}
		}
	}
	return -1, false
}

func zzRingOutputIndices(tx *TransferTxMLP) []int {
	idx := make([]int, 0)
	for j := 0; j < int(tx.txWitness.outForRing); j++ {
		if zzCmtPtr(tx.txos[j]) != nil {
			idx = append(idx, j)
		}
	}
	return idx
}

func zzGenValid(t *testing.T) *TransferTxMLP {
	t.Helper()
	inputs, totalRing, totalSingle, _ := GenerateInputWithTypeSize(0, 5, 8)
	fee := uint64(rand.Intn(int(totalRing + totalSingle)))
	out := totalRing + totalSingle - fee
	var ringVal uint64
	if out > 1 {
		ringVal = uint64(rand.Intn(int(out) - 1))
	}
	singleVal := out - ringVal
	outputs, _ := GenerateOutput(ringVal, singleVal, 1, 1, 1)
	tx, err := pp.TransferTxMLPGen(inputs, outputs, fee, RandomBytes(10))
	if err != nil {
		t.Fatalf("zzGenValid: %v", err)
	}
	if err := pp.TransferTxMLPVerify(tx); err != nil {
		t.Fatalf("zzGenValid: freshly generated tx did not verify: %v", err)
	}
	return tx
}

func zzGenCoinbase(t *testing.T) *CoinbaseTxMLP {
	t.Helper()
	vin := uint64(512)
	desc := []*TxOutputDescMLP{
		{coinAddress: coinAddressPres[rand.Intn(numPre)], coinValuePublicKey: valuePublicKeyPres[rand.Intn(numPre)], value: 2},
		{coinAddress: coinAddressPres[rand.Intn(numPre)], coinValuePublicKey: valuePublicKeyPres[rand.Intn(numPre)], value: 254},
		{coinAddress: coinAddressPres[rand.Intn(numPre)], coinValuePublicKey: valuePublicKeyPres[rand.Intn(numPre)], value: 256},
	}
	cb, err := pp.CoinbaseTxMLPGen(vin, desc, RandomBytes(10))
	if err != nil {
		t.Fatalf("zzGenCoinbase: %v", err)
	}
	if err := pp.CoinbaseTxMLPVerify(cb); err != nil {
		t.Fatalf("zzGenCoinbase: freshly generated coinbase did not verify: %v", err)
	}
	return cb
}

func TestSoundnessHarness(t *testing.T) {
	InitialAddress()

	type mutation struct {
		name       string
		applicable func(*TransferTxMLP) bool
		f          func(*TransferTxMLP)
	}

	mutations := []mutation{
		{"vPublic+1", nil, func(x *TransferTxMLP) { x.txWitness.vPublic += 1 }},
		{"vPublic-1", nil, func(x *TransferTxMLP) { x.txWitness.vPublic -= 1 }},
		{"serialNumber[0]^=0xff", func(x *TransferTxMLP) bool {
			return len(x.txInputs) > 0 && len(x.txInputs[0].serialNumber) > 0
		}, func(x *TransferTxMLP) {
			x.txInputs[0].serialNumber[0] ^= 0xff
		}},
		{"swapRingMembers", func(x *TransferTxMLP) bool {
			_, ok := zzRingInputWithTwoDistinct(x)
			return ok
		}, func(x *TransferTxMLP) {
			k, _ := zzRingInputWithTwoDistinct(x)
			l := x.txInputs[k].lgrTxoList
			l[0], l[1] = l[1], l[0]
		}},
		{"swapInputCommitments", func(x *TransferTxMLP) bool {
			return len(x.txWitness.cmts_in_p) > 1
		}, func(x *TransferTxMLP) {
			c := x.txWitness.cmts_in_p
			c[0], c[1] = c[1], c[0]
		}},
		{"forgeInputCommitment", func(x *TransferTxMLP) bool {
			return len(x.txWitness.cmts_in_p) > 1
		}, func(x *TransferTxMLP) {
			// replace the spent-coin commitment with a different, well-formed one
			x.txWitness.cmts_in_p[0] = x.txWitness.cmts_in_p[1]
		}},
		{"swapOutputCommitments", func(x *TransferTxMLP) bool {
			return len(zzRingOutputIndices(x)) >= 2
		}, func(x *TransferTxMLP) {
			idx := zzRingOutputIndices(x)
			pa, pb := zzCmtPtr(x.txos[idx[0]]), zzCmtPtr(x.txos[idx[1]])
			*pa, *pb = *pb, *pa
		}},
	}

	ran, skipped, accepted := 0, 0, 0
	for _, m := range mutations {
		tx := zzGenValid(t)
		if m.applicable != nil && !m.applicable(tx) {
			fmt.Printf("SKIP %q: precondition not met on this tx\n", m.name)
			skipped++
			continue
		}
		m.f(tx)
		ran++
		if err := pp.TransferTxMLPVerify(tx); err == nil {
			accepted++
			t.Errorf("ACCEPTED %q: the verifier accepted a tampered transfer tx (soundness bug)", m.name)
		} else {
			fmt.Printf("REJECTED %q: %v\n", m.name, err)
		}
	}

	// Coinbase (money-creation) path: verifyBalanceProofCbTx.
	cbRan, cbSkipped, cbAccepted := 0, 0, 0
	cbMutations := []struct {
		name       string
		applicable func(*CoinbaseTxMLP) bool
		f          func(*CoinbaseTxMLP)
	}{
		{"cbVin+1", nil, func(x *CoinbaseTxMLP) { x.vin += 1 }},
		{"cbSwapOutputCommitments", func(x *CoinbaseTxMLP) bool {
			return len(x.txos) >= 2 && zzCmtPtr(x.txos[0]) != nil && zzCmtPtr(x.txos[1]) != nil
		}, func(x *CoinbaseTxMLP) {
			pa, pb := zzCmtPtr(x.txos[0]), zzCmtPtr(x.txos[1])
			*pa, *pb = *pb, *pa
		}},
		{"cbForgeOutputCommitment", func(x *CoinbaseTxMLP) bool {
			return len(x.txos) >= 2 && zzCmtPtr(x.txos[0]) != nil && zzCmtPtr(x.txos[1]) != nil
		}, func(x *CoinbaseTxMLP) {
			*zzCmtPtr(x.txos[0]) = *zzCmtPtr(x.txos[1])
		}},
	}
	for _, m := range cbMutations {
		cb := zzGenCoinbase(t)
		if m.applicable != nil && !m.applicable(cb) {
			fmt.Printf("SKIP %q: precondition not met on this coinbase\n", m.name)
			cbSkipped++
			continue
		}
		m.f(cb)
		cbRan++
		if err := pp.CoinbaseTxMLPVerify(cb); err == nil {
			cbAccepted++
			t.Errorf("ACCEPTED %q: the verifier accepted a tampered coinbase tx (soundness bug)", m.name)
		} else {
			fmt.Printf("REJECTED %q: %v\n", m.name, err)
		}
	}

	fmt.Printf("SUMMARY: transfer(ran=%d skipped=%d accepted=%d) coinbase(ran=%d skipped=%d accepted=%d)\n",
		ran, skipped, accepted, cbRan, cbSkipped, cbAccepted)
	if ran == 0 || cbRan == 0 {
		t.Fatalf("SUMMARY: a mutation family never ran (preconditions never met)")
	}
}
