# AUTONOMOUS HUNT QUEUE — pivoting until a payable bug

Rule: no payment before submission. A target is dropped the moment it is audited/closed with no
payable finding. Every result is recorded here and in `research/<target>/`.

Status legend: TODO / IN PROGRESS / NO PAYABLE (drop) / PAYABLE (stop, write up).

| # | target | chain/TVL | repo | status |
|---|--------|-----------|------|--------|
| 1 | Across | Eth bridge ~$12M | across-protocol/contracts | NO PAYABLE (audited core; new SP1Helios permissioned) |
| 2 | Silo V3 | lending | silo-finance/silo-contracts-v3 | NO PAYABLE (530 files, Immunefi + known issues) |
| 3 | Fluid | lending/DEX | instadapp/fluid-contracts-public | NO PAYABLE (471 files, hevily audited) |
| 4 | Morpho Blue | lending | morpho-org/morpho-blue | NO PAYABLE (audited core + periphery) |
| 5 | Pendle | yield | pendle-finance/pendle-core-v2-public | NO PAYABLE (278 files, audited) |
| 6 | v4lend auction/lease | Uniswap v4 | revert-finance/v4lend | NO PAYABLE (deep dive: auction controller post-audit) |
| 7 | Obol OWR/OTR | staking | ObolNetwork/obol-splits | NO PAYABLE (legacy, known issues) |
| 8 | WTN v2 (RWA yield) | Eth ~$49M | wise-foundation/wise-telecom-nodes-v2 | IN PROGRESS (core sound so far) |
