package pqringctx

// Soundness mutation harness for the MLP transfer path.
//
// It generates a *valid* transfer transaction with the package's own test
// helpers, then applies one targeted tamper at a time and asserts that
// TransferTxMLPVerify rejects the result. An accepted tamper is a soundness
// failure: the verifier would let value move on a transaction it did not
// actually authorise.
//
// This file is not part of the pqringctx tree. `run.py` copies the tree to a
// temporary directory, drops this file into the package (so it can read the
// unexported fields), and runs it with `go test`.

import (
	"fmt"
	"math/rand"
	"testing"
)

func soundnessGenValid(t *testing.T) *TransferTxMLP {
	t.Helper()
	inputs, totalRing, totalSingle, _ := GenerateInputWithTypeSize(0, 5, 100)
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
		t.Fatalf("TransferTxMLPGen: %v", err)
	}
	return tx
}

func TestSoundnessHarness(t *testing.T) {
	InitialAddress()

	base := soundnessGenValid(t)
	if err := pp.TransferTxMLPVerify(base); err != nil {
		t.Fatalf("baseline: a valid transfer tx did not verify: %v", err)
	}

	mutations := []struct {
		name string
		f    func(*TransferTxMLP)
	}{
		{"vPublic+1", func(x *TransferTxMLP) { x.txWitness.vPublic += 1 }},
		{"vPublic-1", func(x *TransferTxMLP) { x.txWitness.vPublic -= 1 }},
		{"serialNumber[0]^=0xff", func(x *TransferTxMLP) {
			if len(x.txInputs) > 0 && len(x.txInputs[0].serialNumber) > 0 {
				x.txInputs[0].serialNumber[0] ^= 0xff
			}
		}},
		{"swapRingMembers", func(x *TransferTxMLP) {
			if len(x.txInputs) > 0 && len(x.txInputs[0].lgrTxoList) > 1 {
				l := x.txInputs[0].lgrTxoList
				l[0], l[1] = l[1], l[0]
			}
		}},
	}

	for _, m := range mutations {
		tx := soundnessGenValid(t)
		m.f(tx)
		if err := pp.TransferTxMLPVerify(tx); err == nil {
			t.Errorf("ACCEPTED %q: the verifier accepted a tampered transfer tx (soundness bug)", m.name)
		} else {
			fmt.Printf("REJECTED %q: %v\n", m.name, err)
		}
	}
}
