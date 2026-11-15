# research/external-source — external-source EVM validation (Mission 03)

This directory holds the evidence for BLACKHEART's first end-to-end run against
**unfamiliar, independently-maintained** application source compiled to real
bytecode — not a Python model and not a BLACKHEART fixture.

## What was run

* Target: **Damn Vulnerable DeFi v4.1.0**, commit
  `64fddf9f96de2782f8868898d68673acb295119c` (a third-party, deliberately
  vulnerable learning target), vendored by `harnesses/dvdf-external/fetch.sh`.
* Runtime: an ephemeral local `anvil` node; each case's contracts deployed from
  their compiled artifacts; the engine's operations dispatched as **real
  transactions** over JSON-RPC. No network, no real funds, loopback only.
* Differential control: a minimal patched contract per case in
  `harnesses/dvdf-external/controls` that differs only by the defence; a detection
  that reproduces on the control is rejected.

## Reproduce

```bash
harnesses/dvdf-external/fetch.sh                       # clone + build DVDF + controls
python3 -m blackheart statespace evm --all \
    --out research/external-source/dvdf_results.json
```

## Result

`dvdf_results.json` records, per case: the minimal attacker sequence, the executed
trace (real tx hashes, gas, before/after state), the violated invariant, and the
verdict. All three cases (one development, two blind) were **detected**,
**independently verified** (`INDEPENDENTLY_VERIFIED`), and the control **did not
reproduce** (`control_reproduced=false`) — i.e. the hit discriminates the
vulnerability from its patch.

| case | suite | detected | verdict | control reproduced | sequences | steps |
|------|-------|----------|---------|--------------------|-----------|-------|
| dvdf-unstoppable | development | yes | INDEPENDENTLY_VERIFIED | no | 9 | 21 |
| dvdf-truster | blind | yes | INDEPENDENTLY_VERIFIED | no | 35 | 96 |
| dvdf-naive-receiver | blind | yes | INDEPENDENTLY_VERIFIED | no | 9 | 21 |

Honesty note: DVDF is *deliberately* vulnerable, so these results demonstrate that
the engine **discovers and independently verifies real bugs in unfamiliar source**;
they are **not** a claim of a novel vulnerability in production software.
