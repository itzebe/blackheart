# Offline execution trace

`blackheart debug tx HASH` replays a **live** transaction over JSON-RPC and asks
the node for a `callTracer`. `blackheart debug trace` is its offline twin: it
runs one message on the local multi-frame EVM (`blackheart/evmworld.py`) and
renders the call tree, every storage write, every log, the state diff and the
value flow. It needs no RPC and no node with `debug_traceTransaction` enabled.

## Why it exists

A node's `callTracer` gives call-level frames, not the storage writes and the
value flow an operator needs to *read* a closed contract. The local machine
records all of it, deterministically, from the bytecode alone — which is what
makes it usable on a decompiled or vendored component with no RPC.

## Usage

```
blackheart debug trace --code 0x602a60005500
blackheart debug trace --code runtime.bin --calldata 0xdeadbeef --value 1 --json
```

- `--code` and `--calldata` accept a `0x` hex string or a file holding hex or
  raw bytes.
- `--caller`, `--value`, `--gas` set the message.
- `--pcs` also records the executed program counters.
- `--out DIR` writes `trace.md` (or `trace.json`).

The command exits `0` when the message succeeds and `1` when it reverts or
halts.

## What a trace is

A description of what one message did. It is **not** a finding, and a reverted
call is not evidence of a vulnerability.

## The value-flow correction

The top-level `msg.value` is credited to the contract's balance, matching what an
internal `CALL` already did. Before, a contract that forwards `msg.value` to a
child (`target.call{value: msg.value}("")`) had no balance to do it and reverted
for a reason unrelated to its code — a false negative in every model that used
the machine to replay a value-carrying message.

## Limits

- It traces *one* message. A multi-transaction sequence is the certifier's job.
- The caller's own balance is not modelled (an EOA is not an account), so the
  value "appears" at the contract; the value flow shows the hop, not a debit.
- Source mapping (pc → source line) is a follow-up; `--pcs` records the pcs but
  the renderer does not yet annotate them.
