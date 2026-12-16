// Fuzz the P2P-reachable transaction-output parser.
//
// CheckTransactionSanityAbe (blockchain/validate.go) is run on every incoming
// P2P transaction. It calls abecryptox.GetTxoPrivacyLevel on each TxOutAbe,
// which for the PQRingCTX scheme calls pqringctxapi.DeserializeTxo(pp, TxoScript).
// That parser validates the *total* length (DeserializeTxoMLP dispatches only on
// TxoRCTPre/TxoRCT/SDN sizes), so a random length is rejected; the interesting
// surface is the *contents* of a correctly-sized script.
//
// This fuzzer feeds correctly-sized random scripts and reports any panic that is
// NOT the known unbounded-VarInt makeslice/OOM (pqringctx PR #6). A non-makeslice
// panic here is a novel, unauthenticated P2P node crash.
package main

import (
	"fmt"
	"math/rand"
	"strings"

	"github.com/pqabelian/abec/abecryptox/abecryptoxparam"
	"github.com/pqabelian/pqringctx/pqringctxapi"
)

func main() {
	pp := abecryptoxparam.PQRingCTXPP
	sizes := []int{pp.TxoRCTPreSerializeSize(), pp.TxoRCTSerializeSize(), pp.TxoSDNSerializeSize()}
	fmt.Printf("valid txo sizes: %v\n", sizes)

	rng := rand.New(rand.NewSource(1))
	const iters = 4000
	novel, known := 0, 0
	for i := 0; i < iters; i++ {
		size := sizes[rng.Intn(len(sizes))]
		script := make([]byte, size)
		rng.Read(script)
		func() {
			defer func() {
				if r := recover(); r != nil {
					msg := fmt.Sprint(r)
					if strings.Contains(msg, "makeslice") || strings.Contains(msg, "out of memory") {
						known++
						return
					}
					novel++
					if novel <= 5 {
						fmt.Printf("NOVEL PANIC size=%d: %v\n", size, r)
					}
				}
			}()
			_, _ = pqringctxapi.DeserializeTxo(pp, script)
		}()
	}
	fmt.Printf("done: %d iters, %d known (makeslice/OOM), %d NOVEL panics\n", iters, known, novel)
}
