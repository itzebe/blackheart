# Reproduction guide — BH-M12-ACROSS-CF-FEE-RECIPIENT

Everything below runs **locally** on a mainnet fork. Nothing is written on-chain and no key is
required. Do not run any of this against production.

## 0. Environment (verified)

- **Foundry:** `forge 1.7.1` (Commit `4072e48705af9d93e3c0f6e29e93b5e9a40caed8`). The Across repo
  pins the same version in `.foundry-version`.
- **Target source:** `across-protocol/contracts` at commit
  `08af0a131502b700030351fd655665e02e377768` (tag lineage `v5.1.0-5-g08af0a1`).
- **Foundry profile:** `FOUNDRY_PROFILE=local-test` (this sets `revert_strings="default"`; the
  default profile uses `revert_strings="strip"` and produces spurious failures).
- **Compiler:** solc 0.8.30, `via_ir = true`, `evm_version = "prague"`.
- **Fork block:** Ethereum mainnet **25642306** (one block before the fee-bearing execution).

## 1. RPC requirements (and known provider limitations)

- **Archive node required** for historical `eth_call` / `eth_getCode` / `balanceOf` at block
  25642306.
- **Working in this investigation:** `https://eth.drpc.org` (archive calls OK).
- **Known limitations discovered during the investigation (do not re-learn the hard way):**
  - `eth.drpc.org` **caps `eth_getLogs` ranges at 10,000 blocks** and — worse — **silently returns
    `[]`** when the range is too large (a false "0 events"). Do not trust a zero result from it
    over a wide range.
  - For **wide-range / full-history `eth_getLogs`**, use `https://mainnet.gateway.tenderly.co`,
    which accepts the entire range in one call. (The full-range scans in `logs/` were produced
    with it.)
  - `https://eth.blockscout.com/api` (Etherscan-compatible) is **hard rate-limited** on
    unauthenticated bursts ("Too many requests").
  - `rpc.ankr.com`, `cloudflare-eth.com`, `eth.llamarpc.com` do **not** work from this sandbox.

Set the endpoint for the fork:

```bash
export NODE_URL_1=https://eth.drpc.org   # any archive-capable Ethereum mainnet RPC
```

## 2. Fetch and build the target

```bash
cd /workspace/project/blackheart
./harnesses/across-protocol/fetch.sh      # clones across-protocol/contracts at the pinned commit
cd harnesses/across-protocol/vendor
# install the archived PoCs into the vendor test tree (they are archived under findings/…/poc/)
cp /workspace/project/blackheart/findings/BH-M12-ACROSS-CF-FEE-RECIPIENT/poc/*.t.sol \
   test/evm/foundry/local/
```

## 3. Run the Mission 12 PoC (recipient substitution + control)

```bash
cd harnesses/across-protocol/vendor
NODE_URL_1=$NODE_URL_1 FOUNDRY_PROFILE=local-test forge test \
  --match-path test/evm/foundry/local/Blackheart_M12_LiveRouteFeeTheft.t.sol -vv
```

Expected result (archived in `reproduction/poc-mainnet-fork-run.txt`):

```
[PASS] test_precondition_counterfactual_funded_state()   (proxy: 0 code, 1,000 USDC at block 25642306)
[PASS] test_live_route_nonzero_fee_redirected()          (attacker +91,600 = 0.0916 USDC; real relayer +0)
[PASS] test_control_changed_fee_amount_reverts()         (changing the signed fee AMOUNT reverts)
3 tests passed, 0 failed
```

The three tests prove, in order: (1) the target is a literal counterfactual — it holds 1,000 USDC
and has no code; (2) the real signed payload, with only `executionFeeRecipient` swapped, pays the
fee to an unprivileged EOA; (3) the fee **amount** *is* bound by the signature, isolating the gap
to the recipient field alone.

## 4. Run the Mission 10 PoC and the Mission 11 adversarial suite

```bash
cd harnesses/across-protocol/vendor
NODE_URL_1=$NODE_URL_1 FOUNDRY_PROFILE=local-test forge test \
  --match-path test/evm/foundry/local/Blackheart_CounterfactualFeeTheft.t.sol
#   -> 3 passed

NODE_URL_1=$NODE_URL_1 FOUNDRY_PROFILE=local-test forge test \
  --match-path test/evm/foundry/local/Blackheart_M11_Adversarial.t.sol
#   -> 20 passed
```

## 5. Independent verification of the Merkle leaf (no fork needed)

`reproduction/verify_leaf.py` reconstructs the leaf `keccak(abi.encode(implementation,
keccak(params)))` from the real `params` in `transactions/` and checks it against the proxy's live
`activeRoot()` (`0xe7dca4f744d22ca13139da28a47f6f316e0158e9caa92e4381363b8bb8bd042d`). It prints
`VERIFIED = True`. This proves the replayed parameters are the genuine, authorized ones.

## 6. Decode the real transaction

`reproduction/decode_exec.py` decodes the `aggregate3 → deployIfNeededAndExecute → execute`
calldata chain from `transactions/tx-exec-2-raw-input.txt` (the raw input of the fee-bearing
transaction). Note: that transaction was submitted by an **EIP-7702 delegated EOA**
(`0xf1d1ABa8…`), so its `to` is the EOA itself and the Multicall3/factory calldata follows a
delegation-designator prefix in the input.

## 7. Evidence integrity

Verify the archive against `SHA256SUMS.txt` (from the case directory):

```bash
cd findings/BH-M12-ACROSS-CF-FEE-RECIPIENT
sha256sum -c SHA256SUMS.txt
```

## 8. Outstanding limitations

- No **unexecuted** (pending, mempool) signature was observed — the backend signer key is
  off-chain. The PoC therefore proves the *contract's behaviour* using a signature that the live
  contract **really accepted** on mainnet (the fee-bearing transaction), which is a stronger
  demonstration than a synthetic signature would be.
- The practical economic value depends on how often signatures are visible before inclusion, which
  is not measurable from public data alone.
- The Across backend / off-chain code is private and was not reviewed.
