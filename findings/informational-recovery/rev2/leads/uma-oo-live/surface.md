# Attack-surface ingestion

Root: `/tmp/m2/oo_live/src`

Scanned 11 file(s), 12 contract(s), 90 function(s); 8 candidate lead(s).

> These are leads, not findings. Each entry is a source line that matches a known weakness shape. None is a vulnerability until an attacker sequence reproduces a real impact under the mission's scope.

## Leads

| severity | rule | category | location | function |
|---|---|---|---|---|
| medium | `delegatecall-present` | `storage-collision` | `/tmp/m2/oo_live/src/common/implementation/MultiCaller.sol:17` | `MultiCaller.multicall` |
| medium | `unguarded-state-changer` | `access-control` | `/tmp/m2/oo_live/src/optimistic-oracle-v2/implementation/ManagedOptimisticOracleV2.sol:176` | `ManagedOptimisticOracleV2.addRequestManager` |
| medium | `unguarded-state-changer` | `access-control` | `/tmp/m2/oo_live/src/optimistic-oracle-v2/implementation/ManagedOptimisticOracleV2.sol:185` | `ManagedOptimisticOracleV2.removeRequestManager` |
| medium | `unguarded-state-changer` | `access-control` | `/tmp/m2/oo_live/src/optimistic-oracle-v2/implementation/ManagedOptimisticOracleV2.sol:194` | `ManagedOptimisticOracleV2.addResolver` |
| medium | `unguarded-state-changer` | `access-control` | `/tmp/m2/oo_live/src/optimistic-oracle-v2/implementation/ManagedOptimisticOracleV2.sol:203` | `ManagedOptimisticOracleV2.removeResolver` |
| medium | `unguarded-state-changer` | `access-control` | `/tmp/m2/oo_live/src/optimistic-oracle-v2/implementation/OptimisticOracleV2.sol:565` | `OptimisticOracleV2.settle` |
| low | `unbounded-loop-over-param` | `denial-of-service` | `/tmp/m2/oo_live/src/common/implementation/MultiCaller.sol:17` | `MultiCaller.multicall` |
| low | `unbounded-loop-over-param` | `denial-of-service` | `/tmp/m2/oo_live/src/optimistic-oracle-v2/implementation/ManagedOptimisticOracleV2.sol:99` | `ManagedOptimisticOracleV2.initialize` |

## Detail

### `delegatecall-present` - MultiCaller.multicall

- Category: `storage-collision` (severity hint: medium)
- Location: `/tmp/m2/oo_live/src/common/implementation/MultiCaller.sol:17`
- Why it fired: delegatecall executes foreign code against this contract's storage.
- Evidence: `ult) = address(this).delegatecall(data[i]); if (!success) {`
- Attacker question: Can I influence the delegatecall target or calldata so the code writes my slot?

### `unguarded-state-changer` - ManagedOptimisticOracleV2.addRequestManager

- Category: `access-control` (severity hint: medium)
- Location: `/tmp/m2/oo_live/src/optimistic-oracle-v2/implementation/ManagedOptimisticOracleV2.sol:176`
- Why it fired: An externally callable state changer in a contract that has guards, without a guard.
- Evidence: `external nonpayable addRequestManager(address) with no only* modifier and no msg.sender check`
- Attacker question: Can I call this directly and change state the protocol assumes only an operator changes?

### `unguarded-state-changer` - ManagedOptimisticOracleV2.removeRequestManager

- Category: `access-control` (severity hint: medium)
- Location: `/tmp/m2/oo_live/src/optimistic-oracle-v2/implementation/ManagedOptimisticOracleV2.sol:185`
- Why it fired: An externally callable state changer in a contract that has guards, without a guard.
- Evidence: `external nonpayable removeRequestManager(address) with no only* modifier and no msg.sender check`
- Attacker question: Can I call this directly and change state the protocol assumes only an operator changes?

### `unguarded-state-changer` - ManagedOptimisticOracleV2.addResolver

- Category: `access-control` (severity hint: medium)
- Location: `/tmp/m2/oo_live/src/optimistic-oracle-v2/implementation/ManagedOptimisticOracleV2.sol:194`
- Why it fired: An externally callable state changer in a contract that has guards, without a guard.
- Evidence: `external nonpayable addResolver(address) with no only* modifier and no msg.sender check`
- Attacker question: Can I call this directly and change state the protocol assumes only an operator changes?

### `unguarded-state-changer` - ManagedOptimisticOracleV2.removeResolver

- Category: `access-control` (severity hint: medium)
- Location: `/tmp/m2/oo_live/src/optimistic-oracle-v2/implementation/ManagedOptimisticOracleV2.sol:203`
- Why it fired: An externally callable state changer in a contract that has guards, without a guard.
- Evidence: `external nonpayable removeResolver(address) with no only* modifier and no msg.sender check`
- Attacker question: Can I call this directly and change state the protocol assumes only an operator changes?

### `unguarded-state-changer` - OptimisticOracleV2.settle

- Category: `access-control` (severity hint: medium)
- Location: `/tmp/m2/oo_live/src/optimistic-oracle-v2/implementation/OptimisticOracleV2.sol:565`
- Why it fired: An externally callable state changer in a contract that has guards, without a guard.
- Evidence: `external nonpayable settle(address,bytes32,uint256,bytes) with no only* modifier and no msg.sender check`
- Attacker question: Can I call this directly and change state the protocol assumes only an operator changes?

### `unbounded-loop-over-param` - MultiCaller.multicall

- Category: `denial-of-service` (severity hint: low)
- Location: `/tmp/m2/oo_live/src/common/implementation/MultiCaller.sol:17`
- Why it fired: A loop over a caller-supplied array can exceed the block gas limit.
- Evidence: `ta.length); for (uint256 i = 0; i < data.length; i++) {`
- Attacker question: Can I pass a large enough array to make this function unexecutable?

### `unbounded-loop-over-param` - ManagedOptimisticOracleV2.initialize

- Category: `denial-of-service` (severity hint: low)
- Location: `/tmp/m2/oo_live/src/optimistic-oracle-v2/implementation/ManagedOptimisticOracleV2.sol:99`
- Why it fired: A loop over a caller-supplied array can exceed the block gas limit.
- Evidence: `for (uint256 i = 0; i < _allowedBondRanges.length; i++) {`
- Attacker question: Can I pass a large enough array to make this function unexecutable?

