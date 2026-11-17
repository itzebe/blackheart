# Counterfactual deposit execution-fee recipient is not signature-authorized and can be redirected by an unprivileged third party

- **Finding ID:** BH-M12-ACROSS-CF-FEE-RECIPIENT
- **Verdict:** STRONGLY_SUPPORTED
- **Target:** Across Protocol counterfactual deposit system (Ethereum mainnet)
- **Component:** contracts/periphery/counterfactual/{CounterfactualDepositVanillaCCTP,CounterfactualDepositCCTP,CounterfactualDepositOFT,CounterfactualDepositSpokePool}.sol
- **Severity:** low
- **Discovery date:** 2026-11-17
- **Researcher:** blackheart

> A finding is only CONFIRMED when it carries evidence and an
> independent verification result. Anything else is labelled
> honestly by its verdict above.

## A. Identification

**finding_id:** BH-M12-ACROSS-CF-FEE-RECIPIENT
**title:** Counterfactual deposit execution-fee recipient is not signature-authorized and can be redirected by an unprivileged third party
**target:** Across Protocol counterfactual deposit system (Ethereum mainnet)
**component:** contracts/periphery/counterfactual/{CounterfactualDepositVanillaCCTP,CounterfactualDepositCCTP,CounterfactualDepositOFT,CounterfactualDepositSpokePool}.sol
**affected_version:** beacon impl 0xD4FdB0930AE127721379D128d9896c88526371E2 (repo HEAD, includes #1494 signature nonces)
**discovery_date:** 2026-11-17
**researcher:** blackheart
**status:** STRONGLY_SUPPORTED

## B. Technical classification

**category:** signature / authorization binding
**cwe:** CWE-347 (Improper Verification of Cryptographic Signature) / CWE-1288
**severity:** low
**security_boundary:** unprivileged EOA -> counterfactual proxy execute(); fee payment destination
**attack_prerequisites:**
- A signed execute payload (params + submitterData) visible before inclusion
- submitterData.executionFee > 0

## C. Root cause

**root_cause_file:** contracts/periphery/counterfactual/CounterfactualDepositVanillaCCTP.sol (and the CCTP/OFT/SpokePool siblings)
**root_cause_location:** EXECUTE_*_TYPEHASH definitions and execute()'s use of submitterData.executionFeeRecipient
**vulnerable_implementation:** The EIP-712 Execute* struct binds executionFee but not executionFeeRecipient; the recipient is read verbatim from caller-supplied submitterData, which is not committed in the Merkle leaf.
**design_mistake:** The fee destination is treated as an execution-time relayer convenience rather than an authorized parameter, unlike Across's own PeripherySigningLib Fees(uint256,address).
**why_controls_failed:** Neither the Merkle leaf (keccak(abi.encode(implementation, keccak(params)))) nor the EIP-712 signature constrains the recipient, so signature verification cannot detect substitution.

## D. Attack analysis

**hypothesis:** An unprivileged actor who observes a signed counterfactual execute payload can substitute their own address as executionFeeRecipient and land it first; the signature still verifies and the fee is paid to the substitute instead of the intended relayer.
**attacker_assumptions:**
- ordinary unprivileged EOA
- can observe or guess a valid signed payload
**attack_preconditions:**
- nonzero executionFee
- signed payload known before inclusion
**attack_sequence:**
- Observe signed (params, submitterData, proof) for a counterfactual execution with executionFee>0
- Replace executionFeeRecipient with the attacker address; leave all signed fields untouched
- Call factory.deployIfNeededAndExecute(salt, initialRoot, execute(...)) first
- Signature verifies, bridge burn executes, fee is paid to the attacker
**required_permissions:** none
**exploitability:** high mechanically; low economically (fee-only)
**consequences:** The intended relayer/executor is not paid; the attacker captures the execution fee.
**attack_scenarios:**
- front-run a relayer's pending execution
- front-run a pending updateRootAndExecute/execute carrying a signed fee

## E. Proof of concept

**repro_environment:** Foundry mainnet fork (Ethereum, block 25642306), solc 0.8.30, via_ir; FOUNDRY_PROFILE=local-test
**repro_steps:**
- forge test --match-path test/evm/foundry/local/Blackheart_M12_LiveRouteFeeTheft.t.sol
**repro_commands:**
- cd harnesses/across-protocol/vendor && NODE_URL_1=<archive-rpc> FOUNDRY_PROFILE=local-test forge test --match-path test/evm/foundry/local/Blackheart_M12_LiveRouteFeeTheft.t.sol -vv
**poc_code:** harnesses/across-protocol/vendor/test/evm/foundry/local/Blackheart_M12_LiveRouteFeeTheft.t.sol
**expected_behavior:** Fee is paid to the signer-intended recipient.
**observed_behavior:** Fee is paid to the substituted recipient; attacker +91,600 (0.0916 USDC), real relayer +0.
**execution_result:** 3 passed, 0 failed (incl. control proving the fee AMOUNT is bound and reverts when changed)
**repro_success_rate:** 3/3 deterministic

## F. Evidence

**evidence_ids:**
- research/mission12-across-protocol/evidence/poc-mainnet-fork-run.txt
- research/mission12-across-protocol/evidence/tx-exec-2-raw-input.txt
- research/mission12-across-protocol/evidence/fee_bearing_execute_calldata.txt
- research/mission12-across-protocol/evidence/full-vanilla_new.json
- research/mission12-across-protocol/evidence/full-vanilla_old.json
- research/mission12-across-protocol/evidence/full-spoke.json
**logs:**
- poc-mainnet-fork-run.txt
**source_refs:**
- contracts/periphery/counterfactual/CounterfactualDepositVanillaCCTP.sol
- contracts/periphery/counterfactual/CounterfactualDepositCCTP.sol
- contracts/periphery/counterfactual/CounterfactualDepositOFT.sol
- contracts/periphery/counterfactual/CounterfactualDepositSpokePool.sol
- reports/openzeppelin/2026/deposit-flow-b4ccae14.md (finding d8784b08…, acknowledged)
**traces:**
- tx 0x2f8578bc5c040cba60933ba96f1253fd7f8e71458fbc357604cdcfaef9cd46d1 block 25642307 (real fee 91,600)
**before_after:** Before: proxy 0xac8fedba… has no code and holds 1,000 USDC (block 25642306). After: proxy deployed, 1,000 USDC burned by CCTP, fee 91,600 routed to caller-chosen recipient.

## G. Independent verification

**verification_methodology:** Leaf reconstructed from real params+implementation and verified against the live activeRoot(); the real signed submitterData from a fee-bearing mainnet tx was replayed on a mainnet fork with only the recipient word changed; a control test changes the signed fee AMOUNT and reverts, isolating the gap to the recipient.
**reviewer:** blackheart (self-review); independent third-party confirmation not yet obtained
**verification_result:** Mechanism confirmed on a real mainnet fork against a signature accepted by the live contract; all four deployed leaves verified to correspond to repo HEAD (immutable-only bytecode diff) and to embed recipient-free typehashes.
**alternative_explanations:**
- The fee may be intended to be zero in practice (it is ~99% of the time), reducing to a non-issue.
- The signer may always set a recipient equal to msg.sender, making substitution moot.
**false_positive_analysis:** Not a false positive: the substitution executes and pays the attacker on the fork. However, it is a duplicate of an acknowledged OpenZeppelin audit issue (root cause identical).
**remaining_uncertainty:** No pending, unexecuted signature was observed (backend key is off-chain), so a live mempool front-run could not be demonstrated; the fork PoC instead proves the contract accepts the substituted recipient.

## H. Impact

**confidentiality_impact:** none
**integrity_impact:** low — payment destination of the execution fee is attacker-controlled
**availability_impact:** none
**privilege_escalation:** none
**affected_scope:** all four counterfactual bridge leaves on every chain sharing the beacon (10, 56, 130, 137, 8453, 42161, …)
**exploit_prerequisites:**
- nonzero executionFee
- signed payload visible pre-inclusion
**severity_justification:** Economic impact bounded to the execution fee (observed 0.048–2.32 USDC; ~12.47 USDC lifetime). No user principal at risk (withdrawal path forces the Merkle-committed user). No realised exploitation. Severity low.

## I. Remediation

**recommended_fix:** Include executionFeeRecipient in the EIP-712 Execute* struct, or commit keccak(submitterData) into the Merkle leaf, so the fee destination is authorized. Mirrors Across's own PeripherySigningLib Fees(uint256,address).
**affected_implementation:** CounterfactualDepositVanillaCCTP / CCTP / OFT / SpokePool
**invariants_to_restore:**
- the execution-fee recipient is exactly the one the signer authorized
**regression_tests:**
- Blackheart_CounterfactualFeeTheft.t.sol
- Blackheart_M11_Adversarial.t.sol
**retest_result:** not retested against a patched build (no patch exists)

## J. Disclosure

**disclosure_policy:** responsible disclosure; authorized scope only
**reporting_channel:** security@across.to / bugs@across.to (bounty)
**report_status:** not reported
**submission_status:** NOT SUBMITTED (authorization not granted; likely duplicate of acknowledged audit finding)
**org_response:** N/A
