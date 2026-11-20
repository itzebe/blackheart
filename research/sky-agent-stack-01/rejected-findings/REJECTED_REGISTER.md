# Rejected findings — SKY-AGENT-STACK-01

Every entry is a hypothesis that was investigated and **not** accepted, with the reason.
Grouped by component. No finding here is reportable.

---

## R01 — `SwapAssetFacet.completeSwap` is unauthenticated ⇒ unauthorized asset pull

**Hypothesis.** `completeSwap(assetOut, assetIn, amountOut)` (deployed
`0xdEF461199cAd81c65AbA3Ab406743fC40c68C5B6`, runtime 6122 B, `VERSION()=1.0.0`) carries no
role modifier. An attacker calls it directly to make the PAU proxy `transferFrom` nothing to
them and `transfer` `amountOut` of `assetOut` out — a direct drain.

**Investigation.** The only guard is `_decreaseRateLimit(getCompleteSwapRateLimitKey(assetOut,
counterpartyProxy, assetIn), amountOut)`, where `counterpartyProxy = msg.sender`. The key is
`keccak256(abi.encode(LIMIT_SWAP_ASSET_COMPLETE, assetOut, msg.sender, assetIn))`.

**Why it fails.** Rate limits are per-key and only exist where governance created them
(`setRateLimitData` is `DEFAULT_ADMIN_ROLE`). A governance-configured limit can only exist for
the *real* counterparty proxy, so an attacker's own address yields a key with
`maxAmount == 0`, and `RateLimits.triggerRateLimitDecrease` reverts
`RateLimits/zero-maxAmount` (`RateLimits.sol:83`). The derivation **is** the access control, and
it fails closed. This is documented in-source at `SwapAssetFacet.sol:141-142`.

**Additional blocker: out of scope.** `SwapAssetFacet` does not appear in the 258-asset scope
table (`../policy/SCOPE_VERBATIM.md`). Even a real bug here would be ineligible.

**Verdict: REJECTED** — fail-closed by construction, and out of scope.

---

## R02 — Deployed bytecode differs from the audited source

**Hypothesis.** Audited source ≠ live bytecode, so a hidden backdoor or stale build is live.

**Investigation.** Compiled each in-scope contract at its registry-pinned commit with the
matching solc, then compared `eth_getCode` **byte-for-byte**.

- PAS `BeamState` 7168 B, `Configurator` 4129 B, `Timelock` 10865 B — all **exact matches**
  (Configurator required substituting the `beamState` immutable into the compiled zero word;
  9 occurrences, all identical, then exact).
- Ethereum facets `SwapAssetFacet`, `TransferAssetFacet`, `MerklFacet` — executable code
  **identical**; the only difference is the 32-byte IPFS metadata hash at the tail.

**Why it fails.** There is no discrepancy to exploit. Detail and commands in
`../contracts/DEPLOYMENT_IDENTITY.md`.

**Verdict: REJECTED** — positively disproved with byte-level evidence.

---

## R03 — `AdministeredAgentFactory` shipped unaudited (CREATE → CREATE2) code

**Hypothesis.** Registry deploys `@6d09622 (v1.1.0)` while audits only cover `v1.0.0`
(`5e6b52f`). The post-audit CREATE2 salt change is unaudited and live.

**Investigation.** The audit-coverage gap is **real** (4 post-audit commits). But:

1. Live factory bytecode differs from the `@6d09622` build by **64 bytes = the two IPFS
   metadata hashes only**; both sides are solc 0.8.34 (`64736f6c63430008220033`).
2. `deploy(address admin, bytes32 salt)` is permissionless **by design** — the caller supplies
   `admin`, so the caller owns what it deploys.
3. `isInstance` is written but **never read** by any privilege path in any of the four in-scope
   repos (exhaustive grep, including `PAUInit`, `DefaultPAUAssembler`, `PAUFactory`). No trust
   decision depends on it.

**Additional blocker: scope pins the audited commit.** The scope entry is
`pau-administered-agent/**5e6b52f**/src/AdministeredAgentFactory.sol` — i.e. v1.0.0, not the
deployed `6d09622`. The post-audit delta is outside the pinned scope.

**Verdict: REJECTED** — coverage gap, no exploitable consequence, and out of pinned scope.

---

## R04 — `SubProxyMethods.transfer` is unauthenticated ⇒ SubProxy drain

**Hypothesis.** `SubProxyMethods.transfer(token, to, amount)` has no access control. It is
`delegatecall`ed from `SubProxy`, so `msg.sender` context is the SubProxy; a direct call would
move the SubProxy's tokens to an attacker.

**Investigation.** Read `SubProxy` at the README-pinned `endgame-toolkit@a98f53d`
(`src/SubProxy.sol:74`):

```solidity
function exec(address target, bytes calldata args) external payable auth returns (bytes memory out)
```

`auth` is `require(wards[msg.sender] == 1)`. `transfer` is only reachable *through* `exec`, and
`exec` is `auth`-gated. A direct call to `SubProxyMethods` would act on `SubProxyMethods`'s own
(empty) balance, not the SubProxy's.

**Verdict: REJECTED** — correctly protected by the calling proxy.

---

## R05 — `WEETHModule.claimWithdrawal` is ungated ⇒ ETH/WETH theft

**Hypothesis.** Only ungated value-moving function found by the auth sweep.

**Investigation.** Line 122: `require(msg.sender == _getWEETHModuleStorage().proxy,
"WEETHModule/invalid-sender")`. The `proxy` is set once in `initialize` behind the `initializer`
modifier and is never settable afterwards; the implementation is `_disableInitializers()`d in the
constructor.

**Verdict: REJECTED** — proxy-only, immutably configured.

---

## R06 — `PASMom` can permanently `pause()` the Timelock (governance DoS)

**Hypothesis.** `PASMom.pause()` → `timelock.pause()` requires only `auth`. `unpause()` needs
`DEFAULT_ADMIN_ROLE`. If admin is renounced, pause is irreversible ⇒ "prevention of governance
participation" (Critical).

**Investigation.** Live state: **both** Base `0x2ACADc011b4fc13072F92231D1216c16deac5188` and
Arbitrum `0x66d3653e66F7edb973549CFA3b46F22298B8f983` report `paused() == 1`.

But `L2PASDeployer.sol:75-76` shows this is an explicit deploy option (`cfg.timelockPaused` →
`PASInit.pauseTimelock`), and `PASInit.unpauseTimelock` (line 169-179) unpauses **and** grants
`PAUSER_ROLE` to the configured pausers. So "deployed paused" is the documented intended state,
not a stuck one.

`PASMom` itself is `auth`-gated: `isAuthorized` returns true only for `owner`, or via
`authority.canCall(src, address(this), sig)`. An unprivileged actor cannot call `pause()`.

**Verdict: REJECTED** — intended deploy state; the emergency path is properly gated.

---

## R07 — PAUFactory `isInstance` maps let a fake controller bypass `SwapAssetFacet`'s check

**Hypothesis.** `initiateSwap` validates the counterparty via
`hasRole(counterpartyProxy.CONTROLLER(), counterpartyController)`. An attacker deploys a
contract returning an arbitrary `CONTROLLER()` and `hasRole == true`, passing the check.

**Investigation.** The check only establishes that the attacker controls both addresses — which
is exactly what `msg.sender`-keyed rate limits already assume. The subsequent transfer is bounded
by the **initiator's own** rate limit on `(assetOut, attackerProxy, attackerController, assetIn)`,
which governance never configured ⇒ `zero-maxAmount` revert. `DefaultPAUAssembler.deploy` grants
nothing to an arbitrary deployer: it sets `admin = address(this)` then revokes its own roles
(step 5), so a permissionless `deploy` yields a stack the attacker does not control.

**Verdict: REJECTED** — no privilege gain; rate limits are keyed on the real counterparty.

---

## R08 — `ValueRegistry` key bookkeeping corruption (duplicate keys / zero key / index swap)

**Hypothesis.** `_setValue` / `_removeValue` maintain a packed array + `pos` mapping; a duplicate
key or the `bytes32(0)` key could corrupt `keys`/`values` and make `getValue` return a stale
value for a different key — financially consequential for consumers like `STUSDS_VALUE_REGISTRY`.

**Investigation.** Traced all three paths:

- Update path requires `count() > 0 && keys[values[_key].pos] == _key`, so a duplicate key
  updates in place and never appends twice.
- Insert path pushes then sets `pos = count() - 1`; `count()` is read **after** the push, so the
  index is correct.
- Remove uses swap-and-pop and rewrites `values[move].pos = index` **before** `delete
  values[_key]`; if `move == _key` the order still leaves a consistent (deleted) state, and the
  following `keys.pop()` makes `count()` shrink so the stale `pos` can never satisfy the
  `keys[pos] == key` guard again.
- `bytes32(0)` is not special-cased, but it behaves as an ordinary key and cannot alias another.

**Verdict: REJECTED** — internally consistent; no corruption found.

---

## R09 — `completeSwap` counterparty rate-limit *increase* is attacker-controlled

**Hypothesis.** `_tryIncreaseRateLimit` in `completeSwap` credits the *counterparty's* limit key.
An attacker calling `completeSwap` from their own address could inflate their own key's limit,
then use it.

**Investigation.** `completeSwap` first `_decreaseRateLimit(...)`s the same key pair. If no limit
exists, that reverts before the increase is reached. If a limit does exist, only the genuine
counterparty proxy can be `msg.sender` for that key, so an attacker cannot mint a key with a
non-zero `maxAmount` in the first place. `_tryIncreaseRateLimit` also no-ops when
`maxAmount == 0` (`Facet.sol:58-61`).

**Verdict: REJECTED** — the decrease-before-increase ordering is fail-closed.

---

## Classes swept and found clean (no hypothesis survived first contact)

- **Auth sweep** of every in-scope facet: only 4 ungated state-changing functions exist across
  `diamond-pau/src/facets/**` — `OTCBuffer.initialize`, `WEETHModule.initialize`,
  `WEETHModule.claimWithdrawal`, `SwapAssetFacet.completeSwap`. All four resolved above or are
  `initializer`-gated with `_disableInitializers()` in the constructor.
- **Slippage**: `CurveFacet`, `OTCFacet`, `UniswapV3Facet`, `CCTPFacet` all take
  `minAmountOut`/`maxSlippage` and enforce it; `CCTPFacet` bounds fee caps
  (`minFeeCapRate <= maxFeeCapRate < 100%`).
- **Rate limits**: `RateLimits.getCurrentRateLimit` is
  `min(slope * (now - lastUpdated) + lastAmount, maxAmount)` with an explicit unlimited
  short-circuit; `triggerRateLimitDecrease` checks `amountToDecrease <= currentRateLimit`.
- **PAS `roleAuth`**: `userRoles[msg.sender] & actionsRoles[msg.sig] != 0 || wards[msg.sender]`.
  A zero mask denies. No bitmask bypass.
- **PAS `Timelock`**: `scheduleBatch` rejects `targets[i] == address(this)`; single `schedule`/
  `execute` are disabled; `EXECUTOR_ROLE` is granted to `address(0)` (intended permissionless
  execution after the delay); `DEFAULT_ADMIN_ROLE` is revoked from the contract itself.
- **`updateDelayImmediately`**: self-calls `this.updateDelay(newDelay)`; OZ's `updateDelay`
  requires `sender == address(this)` and performs **no role check**, so the revoke of
  `address(this)`'s admin does not block it. Callable only by `DEFAULT_ADMIN_ROLE`.
