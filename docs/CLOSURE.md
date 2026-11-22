# Closing the loop: source, control, proof, price

`blackheart pipeline` is the one command from a verified deployment to a
finding. This page records the additive pieces around it, what each one proves,
and what it still cannot do. Every claim here is exercised by a test.

## The shape

```
verified source ──compile──> runtime binding
      │                         │
      ├── synthesis ──> model ──certify──> witness
      │                                   │
      │                          ┌────────┼─────────┐
      │                          │        │         │
      │                     source PoC  control   mutation
      │                          │        │       audit
      └────────────── price ─────┴────────┴─────────┘
                                      │
                              independent review
                                      │
                                 finding
```

None of these stages is a new search engine. Each calls an existing tested
module and carries that module's verdict.

## Commands

```bash
# Compile verified source and bind it to the deployed runtime (needs solc/forge)
blackheart pipeline --chain-id 1 --address 0x... --rpc https://... --block 19000000

# Compose several contracts with explicit cross-contract links
blackheart closure protocol --source ./src --link Vault.deposit=Token.mint --certify

# Replay a witness against a fixed/patched control
blackheart closure control --target-source ./vulnerable --control-source ./fixed \
  --contract Vault --steps witness.json --compatibility record.json --repository owner/repo

# Prove a symbolic witness on the concrete EVM
blackheart closure bytecode --runtime runtime.hex --witness witness.json

# Audit invariant strength
blackheart closure mutate --source ./src --contract Vault

# Plan from the program's own policy (allowed / excluded / unknown)
blackheart closure plan --policy policy.md --program example --profile profile.json

# Render and run a source-level Foundry PoC
blackheart closure poc --source ./src --contract Vault --steps witness.json \
  --invariant conservation:balance-totalSupply --compatibility record.json \
  --repository owner/repo

# Price an ordering attack
blackheart closure market --pool-in 1000000000000000000 \
  --pool-out 1000000000000000000 --victim 100000000000000000 \
  --attacker 10000000000000000

# Durable, deduplicated corpus
blackheart closure corpus --path corpus.jsonl --add '{"target":"A"}' --verdict PASS
blackheart closure corpus --path corpus.jsonl --verify

# Use a verified independent reviewer when one is configured
blackheart closure review --prompt review.md
```

## Honest limits

| Area | What it does | What it still lacks |
|---|---|---|
| Solidity semantics | Fixed statement subset: assignment, `+=`/`-=`, mapping writes, `require`/if-revert, literal-bound loops | A general Solidity interpreter; unmodelled statements do not move state |
| Compilation | Real `solc`/`forge` compile of verified source; runtime compared after metadata stripping | Compiler and imports must be available; a metadata match is not semantic equivalence |
| Source PoC | Foundry test importing the real source and asserting a conservation invariant | Only `conservation:<mapping>-<total>`; constructor arguments are not inferred |
| Protocol composition | Multiple contracts, namespaced state, explicit links | Links are declared, not inferred from external calls; a caller with no own-state change does not fire a link |
| Control | Verified address or pinned shallow-fetched commit; model replay | No automatic patch discovery; model-level unless also run as a PoC |
| Mutation audit | Generic numeric mutations, CAUGHT/SURVIVED | Mutations are not class-specific; a survivor warns about the oracle, not a bug |
| Market | Constant-product sandwich with fees, gas, bribe; liquidation bonus | No order book, lending curve, live reserves or cross-venue routing |
| Policy planning | Three-valued class eligibility from a normalized policy | Does not fetch or verify the policy; unverified policy is advisory |
| Reviewer | Direct use of a resolved distinct, probed model | Requires a separately authenticated provider; absent means `UNAVAILABLE`, never a fabricated review |
| Corpus / parallel | Bounded thread pool, chained deduplicated store | Threads only; the corpus stores results, it does not search |
| Bytecode witness | Concrete EVM replay of halt and declared storage | One message call; not the source cause or a stateful multi-call sequence |

## Statuses that must not be upgraded

- `RECOMPILE_FAILED` is not `source_bound`.
- `INCOMPLETE` is not a failed reproduction.
- `CONTROL_ALSO_VULNERABLE` is not specificity.
- `SURVIVED` is not a bug; it is weak evidence about an invariant.
- `UNAVAILABLE` is not an independent review.
- `PASS` on a PoC is a reproduction, not a priced finding.
- A clean bounded search is "not found within budget", never "clean".
