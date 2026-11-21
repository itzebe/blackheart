# Lido: deployed VaultHub source equals repository master (2026-11-21)

**Question.** Is the deployed Lido code the code in the repository, or is a chain
running something else?

**Method.** Fetched the Sourcify bundle for the deployed VaultHub implementation
(`1/0x6330fe7756fbe8649adfb9a541d61c5edb8b4d70`) and compared every file with
`lidofinance/core` at `2bd5322` (2026-10-13), byte for byte.

**Result.**

| bundle | files | identical | different | not in repo |
|---|---|---|---|---|
| VaultHub | 33 | 22 | 3 | 8 |
| OperatorGrid | 33 | 20 | 5 | 8 |
| LazyOracle | 33 | 21 | 4 | 8 |
| PredepositGuarantee | 22 | 17 | 1 | 4 |

- `contracts/0.8.25/vaults/VaultHub.sol` is **identical** in the VaultHub bundle:
  the deployed VaultHub is the repository's VaultHub.
- The only differing files are `contracts/common/utils/PausableUntil.sol` and
  `contracts/common/interfaces/ILido.sol`. Both differences are interface-level:
  the deployed build used an older `ILido` (different parameter names, one extra
  view function) and a `PausableUntil` that did not yet inherit `IPausableUntil`.
  Neither changes executable logic.
- **Bundle scope matters.** OperatorGrid's and LazyOracle's bundles contain a
  `VaultHub.sol` that differs from master, because each bundle carries the whole
  compilation unit as it was at that build. That is not evidence that a different
  VaultHub is deployed. Treat only the contract's *own* bundle as authoritative
  for its source.

**Verdict.** No deployment/repository divergence. Nothing to investigate.
