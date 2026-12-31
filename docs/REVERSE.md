# Reverse engineering a closed component

`blackheart reverse` recovers the structure of a deployed contract from its
runtime bytecode, with no source, no verified-source service and no RPC required.
It is the native answer to the question Heimdall, evmole, surya and Panoramix each
answer in part: *what is this contract, and where could it go wrong?*

```bash
blackheart reverse --code 0x6080...            # hex, or @file.bin-runtime
blackheart reverse --address 0xabc --chain 1   # read-only eth_getCode
blackheart reverse --address 0xabc --json --cfg
blackheart reverse --code @runtime.bin --online-selectors  # name unknown selectors
```

`--online-selectors` asks the keyless OpenChain signature database to name a
selector the built-in table does not know. It is opt-in because it needs the
network, and a selector that collides with several signatures stays `AMBIGUOUS`
rather than being assigned one guessed name.

## What it recovers

| layer | module | what it gives |
|---|---|---|
| instructions, blocks, CFG | `reverse/disasm.py` | leaders, fall-through and jump edges, internal calls and returns, jump tables, reachability |
| per-function behaviour | `reverse/behaviour.py` | storage slots read/written (a computed slot is recorded as `dynamic`, never dropped -- a mapping is state), external calls (CALL/CALLCODE/DELEGATECALL/STATICCALL), value, `SELFDESTRUCT`, `CALLER` checks, logs, creates |
| proxy shape | `reverse/proxy.py` | EIP-1167, EIP-1967 (implementation/admin/beacon), EIP-1822, ZeppelinOS legacy -- from bytecode constants, not storage |
| names | `reverse/abi.py` | selector -> signature from a **computed** table of standard interfaces, plus optional `cast 4byte` or the keyless OpenChain database |
| leads | `reverse/findings.py` | the rules below, each with its offset, its question and its limit |

## The leads

| rule | fires when | category |
|---|---|---|
| `delegatecall-controlled` | a DELEGATECALL whose target/calldata is read from calldata, with no caller check | auth-bypass |
| `selfdestruct-reachable` | SELFDESTRUCT in a dispatch-reachable function with no caller check | denial-of-service |
| `unguarded-state-write` | a constant-slot SSTORE in a function that never reads `CALLER` | access-control |
| `unguarded-sibling-write` | one function writes a slot behind a `CALLER` check and another writes the same slot without one | access-control |
| `unchecked-call-value` | a value-carrying CALL with no caller check | silent-transfer-failure |
| `proxy-write-unprotected` | a write to a proxy slot with no caller check | privilege-escalation |
| `unprotected-initializer` | an `initialize`-shaped function that writes state and never reads `CALLER` | access-control |

## The honesty rules (load-bearing)

- **A recovered body is `UNMODELLED`.** The summary says what the code does with
  storage, value and calls; it never claims to know what the values mean.
- **`clean` is always `False`.** A closed component is not a secure component, and
  a report with no leads is `NO LEADS`, never `CLEAN`.
- **Unread code is `INCOMPLETE`.** A range-checked computed jump (a jump table), a
  truncated PUSH operand or no recovered function exits 2.
- **A caller check is believed only in the `CALLER ... EQ/SUB ... JUMPI` shape.**
  A check assembled differently reads as *not seen*, and the rules require
  `caller_seen is False` -- an ambiguity is never promoted to a lead.
- **A lead is never a finding.** Confirmation needs a witness, evidence and an
  independent verification; the reverse engine produces the reason to look.

## Internal calls and returns

solc compiles `return` as a `JUMP` to an address taken from the stack. Treating
every computed jump as a dispatch would make every real contract `INCOMPLETE`;
treating every return as reaching *every* return site would let each function
inherit every other function's writes, which is how a summary invents a caller
check. The traversal therefore carries the return sites of the calls it has
actually made, so a function's post-call writes are in its summary and a function
that makes no call inherits nothing.

Two precision rules decide whether a destination is even a constant:

- **Only `DUP1` may sit between the `PUSH` and the `JUMP`.** It duplicates the
  top, so the pushed value is still the destination. A `SWAP` or a `DUP2+`
  reorders the stack, and the nearest `PUSH` is then some other value. solc's
  epilogue is `PUSH20 <address literal>; SWAP1; JUMP`, so treating `SWAP` as
  transparent read the literal as a target: on a real 38,964-byte oracle
  implementation that produced **198** "constant jump target is not a block start"
  notes, every one of them a plain return, and left 41 of 53 function summaries
  unattributable (the worst reaching 44 other entries). With the rule, the same
  contract reports **0** such notes and 30 of 53 unattributable, the worst
  reaching 5.
- **A return site must be a `JUMPDEST`.** The byte after a `JUMP` is a block
  leader whether or not it is a `JUMPDEST`, so accepting it blindly made a tail
  call — which has no continuation — return into whatever code followed.


## Worked example

```bash
$ solc --optimize --bin-runtime -o /tmp/v --overwrite Vault.sol
$ blackheart reverse --code @/tmp/v/Vault.bin-runtime
runtime: 521 bytes
verdict: NO LEADS
proxy: NONE
functions (5):
  0x27e235e3 balances(address)  writes=-  calls=-  caller=none
  0x2ddbd13a total()  writes=-  calls=-  caller=none
  0x35faa416 sweep()  writes=['0x1']  calls=-  caller=checked
  0x8da5cb5b owner()  writes=-  calls=-  caller=none
  0xb6b55f25 deposit(uint256)  writes=['0x1']  calls=-  caller=checked
limit: 8 function return jump(s) resolved to the call sites' continuation
note: a recovered body is UNMODELLED; a lead is never a finding.
```

`sweep()` shows a caller check and a write; `owner()` and `balances()` are getters
with neither. That is the surface an operator needs to decide what to read next.

On live mainnet WETH9 (`0xC02a...6Cc2`, read-only `eth_getCode`) the same command
recovers 11 functions: `name/symbol/decimals/totalSupply/balanceOf/allowance` write
nothing, `approve` writes slot `0x0`, `transfer/transferFrom/deposit/withdraw` write
`dynamic` (the `balances` mapping), and `withdraw` makes an external `CALL`. The
verdict is `NO LEADS` -- WETH is guarded by caller-keyed balances -- and `clean` is
still `False`.

## Limits

- No decompilation to source, and no reconstruction of control flow inside a jump
  table.
- A guard enforced by a modifier in another function, or by a proxy admin across a
  DELEGATECALL boundary, is not visible.
- Selectors outside the built-in table are `UNRESOLVED` unless `cast` is installed.
- `--address` needs an RPC that answers `eth_getCode`; no RPC is exit 2.

Acceptance bar: `tests/test_reverse.py` (including a real solc-compiled contract,
no forge).
