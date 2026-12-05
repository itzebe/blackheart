# Generated property harnesses

`blackheart engines stage --generate-harness` (and
`pipeline --engines ... --generate-harness`) turns a recovered Solidity surface
into a runnable Echidna/Medusa project, so an installed engine no longer needs a
hand-written harness before it can be used on a target.

## What is generated

Five templates, chosen from the surface, never guessed:

| Template | Requires | Properties |
|---|---|---|
| `erc4626:attacker-profit` | `deposit(uint256)`, `withdraw(uint256)`, `balanceOf(address)`, an asset with `mint`/`approve`/`transfer`, and a constructor that takes the asset | `echidna_no_attacker_profit`, `echidna_no_zero_share_deposit` |
| `authorization:protected-state` | an explicit `owner`/`admin`/`governance`/`authority` getter and a `set*`/`initialize*`/`pause*` setter | `echidna_protected_state_unchanged` |
| `reentrancy:balance-conservation` | a payable `deposit()` and a `withdraw()` | `echidna_no_reentrancy_profit` |
| `permit:replay` | `permit(address,address,uint256[,bytes32])` and an `allowance(address)` getter | `echidna_no_permit_replay` |
| `authorization:owner-unchanged` | an explicit owner getter and at least one wrappable state-changing function | `echidna_owner_unchanged` |

The ERC4626 harness models an unprivileged attacker and a victim: the attacker
deposits, donates directly to the vault, and withdraws; the property fails when
the attacker ends with more underlying than they supplied (dust tolerance 1e-4)
or when a positive deposit mints zero shares.

The protected-state harness snapshots the owner and every public scalar state
variable, then calls each privileged-looking setter through `vm.prank(ATTACKER)`;
a change is a lead. The reentrancy harness deploys a re-entrant recipient, funds
the bank from a second actor, and asserts the recipient never receives more than
it deposited. The permit harness replays the same permit twice and asserts the
allowance is not credited twice. The owner fallback calls every wrappable
state-changing function as an unprivileged actor and asserts the owner never
changes.

## How it runs

```bash
blackheart engines stage --source path/to/src \
  --engines echidna --generate-harness \
  --harness-contract Vault \
  --compatibility record.json --target-component Vault \
  --repository owner/repo --commit <sha>
```

The generated project is a *derived execution of the same component*, so the
record is bound to the component name, not to the scratch path. Without a
record, the stage is `BLOCKED` and the engine is not invoked.

The pipeline form is:

```bash
blackheart pipeline --source path/to/src --contract Vault \
  --engines echidna --generate-harness \
  --compatibility record.json --repository owner/repo --commit <sha>
```

## Honest limits

- Only the five templates above are generated. A surface that supports none is
  `UNMODELLED` with the reason; it is never a clean result.
- The ERC4626 template does not model payable value transfer, reentrancy or a
  second asset; the reentrancy template models a single re-entrant recipient;
  the permit template supports the 3- and 4-parameter forms; the protected-state
  template snapshots public scalars only (a mapping or string is named in
  `skipped`).
- A surviving property is "not falsified within the budget", never proof of
  safety. A falsified property is a lead; it still needs certification and
  independent verification.
- `skipped` lists every state-changing function the harness does not expose.
- The harness is compiled by the engine's own `crytic-compile`/`solc`; a source
  tree that imports `forge-std`, OpenZeppelin, Solmate or Solady without a
  vendored dependency tree is refused with that reason.

Acceptance bars: `tests/test_harnessgen.py` (unit, including the repo's five
vulnerable/guarded pairs) and `tests/test_harnessgen_live.py` (`-m live`, a real
Echidna run that falsifies the vulnerable member of each pair and leaves the
guarded twin clean).
