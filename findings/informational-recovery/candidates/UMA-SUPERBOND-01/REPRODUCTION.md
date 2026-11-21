# UMA-SUPERBOND-01 — reproduction instructions

Everything below was executed in this mission on 2026-11-21. The output captured
in `evidence/` is the output of these exact commands.

## 1. Toolchain

Foundry `1.10.0` (commit `083e22994195d6a7e3ad3104d0b57f478c9b9062`), installed
from the official release tarball
`foundry_v1.10.0_linux_amd64.tar.gz`, verified against the published
`foundry_v1.10.0_linux_amd64.sha256`
(`90729233bd9a683b872783ae2e3217fb56876fa2a3c37185f13e39dca8525041`).
No paid service, no API key.

## 2. Get the harness and the pinned upstream source

```bash
cp -r harnesses/uma-protocol /tmp/uma-harness
cd /tmp/uma-harness
./fetch.sh
```

`fetch.sh` clones and pins:

| Repo | Commit |
| --- | --- |
| `UMAprotocol/protocol` | `00e962161d9c123de16e3c86c0500a530eaa319b` |
| `UMAprotocol/managed-oracle` | `24a5930ba82bb9a91fb3251d8d7ff243b5d95a7a` |
| `foundry-rs/forge-std` | `15b2df92a05d4d2f76a06653872fefb287e0e01c` |
| `OpenZeppelin/openzeppelin-contracts` | `dc44c9f1a4c3b10af99492eed84f83ed244203f6` |

## 3. The defect, executed

```bash
cd /tmp/uma-harness
forge test --match-contract SuperbondEscalationAttacks -vv
```

Expected: `1 passed`, with logs `bond: 2000000000`,
`asserter delta: 2000000000`, `disputer profit: 1000000000`.

## 4. The differential control

```bash
cp <archive>/candidates/UMA-SUPERBOND-01/evidence/SuperbondControl.t.sol test/uma/
forge test --match-contract SuperbondControl -vv
```

Expected: `2 passed` —

* `test_upstream_resolvesTruthfulSuperbondAssertionFalse` → asserter `−2000000000`, disputer `+1000000000`
* `test_control_resolvesTruthfulSuperbondAssertionTrue` → asserter `+1000000000`, disputer `−2000000000`

The only difference between the two runs is whether the manager implements
`getPrice`. That is the discriminator.

## 5. Read the root cause without a compiler

```bash
cd /tmp/uma-harness/vendor
sed -n '/function getPrice/,/^    }/p' \
  packages/core/contracts/optimistic-oracle-v3/implementation/escalation-manager/BaseEscalationManager.sol
sed -n '/function settleAssertion/,/^    }/p' \
  packages/core/contracts/optimistic-oracle-v3/implementation/OptimisticOracleV3.sol
```

The first prints an empty body; the second prints
`resolvedPrice == numericalTrue ? assertion.asserter : assertion.disputer`.
Both excerpts are in `evidence/source_excerpts.txt`.

## 6. Confirm it is still unfixed upstream

```bash
git clone --filter=blob:none https://github.com/UMAprotocol/protocol.git /tmp/uma-src
git -C /tmp/uma-src show HEAD:packages/core/contracts/optimistic-oracle-v3/implementation/escalation-manager/SuperbondEscalationManager.sol | grep -c "function getPrice"
# 0
```

Captured in `evidence/novelty_check.txt`.

## 7. Confirm no deployment exists

```bash
grep -rn "new .*EscalationManager" --include=*.sol --include=*.js --include=*.ts vendor \
  | grep -v "/test/" | grep -v node_modules      # no output
grep -rl "EscalationManager" vendor/packages/core/networks/*.json   # no output
```

Captured in `evidence/deployment_check.txt`.

## Environment notes

* Foundry writes `out/` and `cache/` under the harness; both are git-ignored.
* The harness copy in `/tmp` is disposable. Nothing in the repository working
  tree is modified by reproduction.
* The repository's own `harnesses/uma-protocol/` was **not** run in place, so the
  working tree stays clean apart from this archive.
