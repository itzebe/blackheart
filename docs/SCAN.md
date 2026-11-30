# Universal rule scan

`blackheart scan <path>` is the breadth layer of BLACKHEART. It opens every
production language it has a rule pack for, surfaces high-signal shapes as
leads with an exact `file:line`, and reports a coverage ledger that refuses to
call an unopened language clean.

It adds **no engine**. The deep passes remain `ingest`, `interrogate`,
`dataflow`, `symbolic`, `assure` and the external tools in `arsenal`. A scan
flag is a **lead**, never a finding.

## Why it exists

The deep engines modelled Solidity, Rust/Substrate, Go/Cosmos and (in part)
Vyper. A tree that carried production code in Move, Cairo, JavaScript/TypeScript,
Java, PHP, Ruby or C# was detected by `compat detect` but had no in-engine rule
set, so a bug there was invisible. `scan` closes that gap and makes the
unscanned case explicit instead of silent.

## Usage

```bash
blackheart scan <path>                 # human-readable report
blackheart scan <path> --json          # machine-readable
blackheart scan <path> --fail-on-lead  # CI: exit 1 when any lead is found
blackheart scan <path> --language Python
blackheart scan <path> --allow-unscanned Kotlin
```

Exit codes: `0` scanned (leads or not), `1` `--fail-on-lead` with a lead,
`2` `BLOCKED` (a production language has no pack and was not explicitly
allowed).

## Coverage ledger (fail-closed)

Each detected language is one of:

| status | meaning |
|---|---|
| `SCANNED` | a rule pack ran over every file of that language |
| `UNSUPPORTED` | production code in a language with no pack — the scan is `BLOCKED` |
| `ALLOWED` | the operator recorded `--allow-unscanned LANG`; the result is `PARTIAL`, never clean |

A detected-but-unpacked language (Kotlin, Swift, Scala, Dart, Elixir, Perl, Lua,
Zig, Objective-C) blocks the scan until the operator records an explicit
exception. A scan that did not open the language carrying production code is
not a clean result.

## Packs

| language | examples of what the pack looks for |
|---|---|
| Solidity | `tx.origin`, `delegatecall`, `selfdestruct`, unlimited approval, timestamp/gasprice dependence, weak randomness |
| Vyper | missing `@nonreentrant`, `raw_call`, `send`, owner write without a check |
| Move | `public(friend)`/`public(script)`, signer without `assert!`, unchecked `borrow_global_mut`/`move_from`, capabilities, coin split |
| Cairo | `#[external]`, `#[l1_handler]`, `call_contract_syscall`, caller without an assert, storage writes, panics |
| JavaScript/TypeScript | `eval`, `new Function`, child processes/`shell:true`, `innerHTML`, unverified `jwt.decode`, weak hash, `Math.random`, disabled TLS, wildcard CORS, prototype pollution, SSRF, path traversal, open redirect, SQL interpolation |
| Python | `eval`/`exec`, `pickle`, unsafe `yaml.load`, `shell=True`/`os.system`, `verify=False`, weak hash, `random` for secrets, SQL interpolation, debug mode, SSRF, path traversal, template injection |
| C/C++ | `strcpy`/`strcat`/`sprintf`/`gets`, `system`/`popen`, `memcpy`, format string, `rand`, `alloca`, `mktemp`, `scanf("%s")` |
| Java | `Runtime.exec`/`ProcessBuilder`, deserialization, SQL concatenation, weak hash, `Random`, `XMLDecoder`, `Class.forName`, LDAP |
| PHP | `eval`, shell functions, dynamic include, `unserialize`, SQL concatenation, weak hash, uploads |
| Ruby | `eval`, shell functions, `YAML.load`, `Marshal.load`, dynamic send, SQL, URL open |
| C# | `Process.Start`, `BinaryFormatter`, SQL concatenation, weak hash, `Random`, assembly/type load |
| Go | `exec.Command`, weak hash, `math/rand`, `InsecureSkipVerify`, SQL `Sprintf`, `unsafe` |
| Rust/Substrate | `unsafe`, `transmute`, `Command::new`, weak hash, `unwrap` |
| TON FunC/Tact | `recv_internal`, `send_raw_message`, `receive`, `self.owner` |
| Generic (every text file) | AWS/GitHub/Slack/Google/Stripe keys, private keys, JWTs, credentials in URLs, debug flags |

## Precision, not noise

Every rule carries an optional **guard**: the safe form on the same line (or a
few lines around it) suppresses the lead. `yaml.load(..., Loader=SafeLoader)`,
`strncpy`, `jwt.verify`, `@nonreentrant`, `assert!` after a signer read, and a
`strncpy` sibling are all guards. `tests/test_scan.py` pins a vulnerable/guarded
twin per language, so a rule that starts firing on the safe form fails the
suite.

## Honesty

- A flag is a lead; a clean scan is not a proof of safety.
- The generic pack runs on every text file, so a live key in `.env` is not
  missed; source packs run on their language's files.
- The scan is regex over source text, not a type-aware dataflow analysis. For
  Solidity, Rust, Go and Vyper the deep engines are still the right tool.
- The capability matrix (`blackheart capability`) names the remaining open gap:
  a lead outside those four languages has no executable model to certify it
  in-engine, so a human still owns the reproduction.
