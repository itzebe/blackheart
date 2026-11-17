---
firm: "OpenZeppelin"
firm_id: "openzeppelin"
project: "Deposit Flow"
audit_year: 2026
audit_date_min: "2026-03-02"
audit_date_max: "2026-03-02"
audit_date_basis: "audit_completion"
audit_type: "infrastructure"
languages: ["Solidity"]
chains: ["EVM", "Other: Tron"]
original_url: "https://www.openzeppelin.com/news/deposit-flow-audit"
report_id: "b4ccae140f7a5bc465cd94fd07b257856613a600e492f7b61dfdc56f3a983464"
engagement_id: "engagement:9c11d90eb45ddeaa90cddf471e250d6eec0d9660f6655ced141c07fcc145964d"
severity_counts: {"critical": 0, "high": 0, "medium": 1, "low": 1, "info": 8, "gas": 0, "unknown": 0}
finding_records: 10
---

## "Lack of Indexed Event Parameters"

finding_uid: "finding:2b4161f5475fae775dbdb75684c8a438c14e858d51620dd696a9fb6d8714ca3a"
finding_id: null
title: "Lack of Indexed Event Parameters"
severity: "info"
status: "fixed"
vuln_group: "quality"
vuln_leaf: "quality.observability_testing"
engagement_id: "engagement:9c11d90eb45ddeaa90cddf471e250d6eec0d9660f6655ced141c07fcc145964d"
body_text_status: "present"
text_withheld: null
body_truncated: false
body_text_redactions: "{}"
text_attribution: null
text_license: null
text_license_url: null
text_source_url: null

<!-- body_text:start -->
### Lack of Indexed Event Parameters

Throughout the codebase, multiple instances of events not having any indexed parameters were identified:

- The CCTPDepositExecuted event of CounterfactualDepositCCTP.sol

- The OFTDepositExecuted event of CounterfactualDepositOFT.sol

- The SpokePoolDepositExecuted event of CounterfactualDepositSpokePool.sol

To improve the ability of off-chain services to search and filter for specific events, consider indexing event parameters.

Update: Resolved in pull request #1346 at commit cde97ee.


<!-- body_text:end -->

## "Misleading NatSpec"

finding_uid: "finding:5888db607aee7da1cde5c82e8e185abb255e95f79561bf95ba08a801699faa60"
finding_id: null
title: "Misleading NatSpec"
severity: "info"
status: "fixed"
vuln_group: "quality"
vuln_leaf: "quality.documentation"
engagement_id: "engagement:9c11d90eb45ddeaa90cddf471e250d6eec0d9660f6655ced141c07fcc145964d"
body_text_status: "present"
text_withheld: null
body_truncated: false
body_text_redactions: "{}"
text_attribution: null
text_license: null
text_license_url: null
text_source_url: null

<!-- body_text:start -->
### Misleading NatSpec

The NatSpec for the execute function within CounterfactualDepositSpokePool, CounterfactualDepositCCTP, CounterfactualDepositOFT, and WithdrawImplementation are identical in that they are inherited from ICounterfactualImplementation. However, the implementations underlying these execute functions are similar only in their input parameters, while the business logic, revert paths, and parameter encodings are different. This creates uncertainty for integrators, especially since these implementations are interacted with via delegatecall.

Consider expanding the NatSpec of the aforementioned contracts to include an implementation-specific overview to avoid ambiguity.

Update: Resolved in pull request #1349 at commit e7cbd90.


<!-- body_text:end -->

## "Missing Docstrings"

finding_uid: "finding:87c6b5a1320f78c19703a8afded6f634044a318e35d23269140741a991a424a6"
finding_id: null
title: "Missing Docstrings"
severity: "info"
status: "fixed"
vuln_group: "quality"
vuln_leaf: "quality.documentation"
engagement_id: "engagement:9c11d90eb45ddeaa90cddf471e250d6eec0d9660f6655ced141c07fcc145964d"
body_text_status: "present"
text_withheld: null
body_truncated: false
body_text_redactions: "{}"
text_attribution: null
text_license: null
text_license_url: null
text_source_url: null

<!-- body_text:start -->
### Missing Docstrings

Throughout the codebase, multiple instances of missing docstrings were identified:

- DirectWithdrawerUpdated, SignerUpdated, SIGNED_WITHDRAW_TYPEHASH, directWithdrawer, signer, setDirectWithdrawer, and setSigner in AdminWithdrawManager.sol

- depositForBurn and CCTPDepositExecuted in CounterfactualDepositCCTP.sol

- deposit and OFTDepositExecuted in CounterfactualDepositOFT.sol

- SpokePoolDepositExecuted and EXECUTE_DEPOSIT_TYPEHASH in CounterfactualDepositSpokePool.sol

Consider thoroughly documenting all functions (and their parameters) that are part of any contract's public API. Functions implementing sensitive functionality, even if not public, should be clearly documented as well. When writing docstrings, consider following the Ethereum Natural Specification Format (NatSpec).

Update: Resolved in pull request #1350 at commit 7eae2f2.


<!-- body_text:end -->

## "Missing Security Contact"

finding_uid: "finding:9fd157ef94768ef53d29dae8c0f7f92c1c344eaba2bd0dc4a866c5d0e43ef4a1"
finding_id: null
title: "Missing Security Contact"
severity: "info"
status: "fixed"
vuln_group: "quality"
vuln_leaf: "quality.documentation"
engagement_id: "engagement:9c11d90eb45ddeaa90cddf471e250d6eec0d9660f6655ced141c07fcc145964d"
body_text_status: "present"
text_withheld: null
body_truncated: false
body_text_redactions: "{}"
text_attribution: null
text_license: null
text_license_url: null
text_source_url: null

<!-- body_text:start -->
### Missing Security Contact

Providing a specific security contact (such as an email address or ENS name) within a smart contract significantly simplifies the process for individuals to communicate if they identify a vulnerability in the code. This practice is quite beneficial as it permits the code owners to dictate the communication channel for vulnerability disclosure, eliminating the risk of miscommunication or failure to report due to a lack of knowledge on how to do so. In addition, if the contract incorporates third-party libraries and a bug surfaces in those, it becomes easier for their maintainers to contact the appropriate person about the problem and provide mitigation instructions.

Throughout the codebase, multiple instances of contracts not having a security contact were identified:

- The ICounterfactualDeposit interface

- The ICounterfactualDepositFactory interface

- The AdminWithdrawManager contract

- The ISponsoredCCTPSrcPeriphery interface

- The CounterfactualDepositCCTP contract

- The CounterfactualDepositFactory contract

- The ISponsoredOFTSrcPeriphery interface

- The CounterfactualDepositOFT contract

- The CounterfactualDepositSpokePool contract

Consider adding a NatSpec comment containing a security contact above each contract definition. Using the @custom:security-contact convention is recommended as it has been adopted by the OpenZeppelin Wizard and the ethereum-lists.

Update: Resolved in pull request #1351 at commit 63eba2a.


<!-- body_text:end -->

## "Setting the SpokePool depositor to the clone disables speed-ups and updated fills"

finding_uid: "finding:c5c8c404c892c1c7def098cdf8dc3e2c2555661529c7a3e08a5565827966a75e"
finding_id: null
title: "Setting the SpokePool depositor to the clone disables speed-ups and updated fills"
severity: "low"
status: "acknowledged"
vuln_group: "bridge"
vuln_leaf: "bridge.message_lifecycle"
engagement_id: "engagement:9c11d90eb45ddeaa90cddf471e250d6eec0d9660f6655ced141c07fcc145964d"
body_text_status: "present"
text_withheld: null
body_truncated: false
body_text_redactions: "{}"
text_attribution: null
text_license: null
text_license_url: null
text_source_url: null

<!-- body_text:start -->
### Setting the SpokePool depositor to the clone disables speed-ups and updated fills

Across V3 supports depositor-driven updates to an unfilled deposit (output amount, recipient, and message) via speedUpDeposit, and relayer-side execution of those updates via fillRelayWithUpdatedDeposit. Both paths verify a depositor signature using _verifyUpdateV3DepositMessage, which in turn calls _verifyDepositorSignature and ultimately SignatureChecker.isValidSignatureNow.

However, CounterfactualDepositSpokePool.execute hard-codes the depositor as the clone address when calling SpokePool.deposit. The clone is an EIP-1167 proxy whose dispatcher implementation (CounterfactualDeposit) does not implement EIP-1271 and exposes only receive() and execute() (CounterfactualDeposit). As a result, depositor signature checks for updates fail on the origin chain, and updated fills also fail on the destination chain because the destination SpokePool verifies the signature against the same relayData.depositor (fillRelayWithUpdatedDeposit). This makes counterfactual deposits effectively immutable after execution, increasing the likelihood of unfilled deposits and capital lock until fillDeadline and refund.

Consider setting depositor to an EOA that can sign updates (for example, a user-controlled refund recipient committed in the Merkle leaf), so speedUpDeposit and fillRelayWithUpdatedDeposit remain usable. Alternatively, consider deploying a deterministic EIP-1271 validator at the same depositor address on all supported destination chains and wiring counterfactual deposits to use that validator as depositor.

Update: Acknowledged, not resolved. However, the team added documentation for this limitation in pull request #1357. The team stated:

We decided that the additional complexity and risks that come with supporting speed-ups and updated fills through the SpokePool flow outweigh the upsides. Speed-ups and updated flows are very rarely (if at all) used currently. Supporting them is not a requirement for the counterfactual system.

## Notes & Additional Information


<!-- body_text:end -->

## "Leaf Parameters Pre-Hash Length Allows Ambiguity"

finding_uid: "finding:ce0db6c8ce401d62cde86cf0d19d069eb3d48d989f18661f00d2349a63ca46a3"
finding_id: null
title: "Leaf Parameters Pre-Hash Length Allows Ambiguity"
severity: "info"
status: "fixed"
vuln_group: "cryptography"
vuln_leaf: "cryptography.proof_validation"
engagement_id: "engagement:9c11d90eb45ddeaa90cddf471e250d6eec0d9660f6655ced141c07fcc145964d"
body_text_status: "present"
text_withheld: null
body_truncated: false
body_text_redactions: "{}"
text_attribution: null
text_license: null
text_license_url: null
text_source_url: null

<!-- body_text:start -->
### Leaf Parameters Pre-Hash Length Allows Ambiguity

The CounterfactualDeposit contract's execute function computes the Merkle leaf as: leaf = keccak256(abi.encode(implementation, keccak256(params))). The abi.encode(address, bytes32) is 64 bytes before hashing. The MerkleProof library warns against 64-byte leaf preimages because internal nodes are also hashed from 64 bytes (bytes32 || bytes32), creating leaf/internal-node ambiguity in generic constructions.

In the CounterfactualDeposit contract, the leaf preimage is structured (address word + keccak256(params)), so practical abuse is infeasible. However, for further hardening consider adding explicit leaf domain separation (for example, prefix or double-hash leaves) and keep off-chain tree construction aligned to remove leaf/internal-node ambiguity by construction.

Update: Resolved in pull request #1352 at commit 7b28c62.

## Conclusion

The diff audit covered several changes to the Across protocol contracts. The primary focus was the addition of counterfactual deposit contracts (including admin and withdrawal related components thereof), which introduce a deterministic "deposit first, deploy later" architecture built around CREATE2/EIP-1167 clone deployments and backend-specific execution paths for SpokePool, CCTP, and OFT bridging. In addition, the changes also included a new Transfer Proxy to support same chain swaps, a Tron-compatible address derivation library, and updates to the OpenZeppelin imports used.

The reviewed changes generally show a clear separation of concerns between factory deployment, shared base logic, and bridge-specific behavior, which improves maintainability and reduces cross-component coupling.

A medium-severity issue was identified which is caused by the relayer having independent control over deposit flow parameters which may run counter to user intentions - allowing for maximal fee extraction or destination-chain selection under certain circumstances. Several low-severity issues and notes were also shared which pertain to code or documentation improvements. There remains an opportunity to harden signature-based authorization and improve documentation around authorization and replay assumptions.

The Across team is appreciated for their responsiveness during the audit.
<!-- body_text:end -->

## "Possible Duplicate Event Emissions"

finding_uid: "finding:d13a8392f0a26c377ffe3ef85ef333e2c7e4057c9cc745f195dd15ae70451c45"
finding_id: null
title: "Possible Duplicate Event Emissions"
severity: "info"
status: "acknowledged"
vuln_group: "quality"
vuln_leaf: "quality.observability_testing"
engagement_id: "engagement:9c11d90eb45ddeaa90cddf471e250d6eec0d9660f6655ced141c07fcc145964d"
body_text_status: "present"
text_withheld: null
body_truncated: false
body_text_redactions: "{}"
text_attribution: null
text_license: null
text_license_url: null
text_source_url: null

<!-- body_text:start -->
### Possible Duplicate Event Emissions

When a setter function does not check if the value being set is different from the existing one, it becomes possible to set the same value repeatedly, creating a potential for event spamming. Repeated emission of identical events can also confuse off-chain clients.

In the AdminWithdrawManager.sol, multiple instances of possible event spamming were identified:

- The setDirectWithdrawer sets the directWithdrawer and emits an event without checking if the value has changed.

- The setSigner sets the signer and emits an event without checking if the value has changed.

Consider adding a check that reverts the transaction if the value being set is identical to the existing one.

Update: Acknowledged, not resolved. The team stated:

Acknowledged with no change


<!-- body_text:end -->

## "EIP-712 Signature Not Bound to Merkle Leaf Enables Cross-Route Replay in CounterfactualDepositSpokePool"

finding_uid: "finding:d8784b087323891fcc58982e6df79f069e48da0b4c536b7a868e7bdce74efdd3"
finding_id: null
title: "EIP-712 Signature Not Bound to Merkle Leaf Enables Cross-Route Replay in CounterfactualDepositSpokePool"
severity: "medium"
status: "acknowledged"
vuln_group: "signature_replay"
vuln_leaf: "signature_replay.payload_binding"
engagement_id: "engagement:9c11d90eb45ddeaa90cddf471e250d6eec0d9660f6655ced141c07fcc145964d"
body_text_status: "present"
text_withheld: null
body_truncated: false
body_text_redactions: "{}"
text_attribution: null
text_license: null
text_license_url: null
text_source_url: null

<!-- body_text:start -->
### EIP-712 Signature Not Bound to Merkle Leaf Enables Cross-Route Replay in CounterfactualDepositSpokePool

The EXECUTE_DEPOSIT_TYPEHASH used by CounterfactualDepositSpokePool for EIP-712 signature verification covers only execution-time parameters from SpokePoolSubmitterData: inputAmount, outputAmount, exclusiveRelayer, exclusivityDeadline, quoteTimestamp, fillDeadline, and signatureDeadline. It does not include any of the nine route-specific fields committed in SpokePoolDepositParams: destinationChainId, inputToken, outputToken, recipient, message, stableExchangeRate, maxFeeFixed, maxFeeBps, and executionFee. The EIP-712 domain separator binds the signature to the clone address but not to a specific leaf within that clone's Merkle tree.

The architecture is designed for a single clone to hold multiple deposit leaves targeting different destination chains — a single-destination clone has limited practical value. Each leaf commits to its own route configuration, including fee parameters calibrated to that destination's gas costs and relayer economics. However, because the signature is leaf-agnostic, an untrusted relayer who observes a pending signature intended for Leaf A can call clone.execute(implementation, paramsB, submitterData, proofB) using Leaf B's parameters and proof instead. The Merkle proof for Leaf B is independently valid, and the signature verification succeeds because none of the differing leaf fields are part of the signed struct. This grants the relayer unilateral choice over which route the user's funds take, enabling several attack vectors:

- The relayer can extract the maximum executionFee across all leaves. The executionFee is deducted from inputAmount and transferred to executionFeeRecipient, which is supplied by the relayer in submitterData and not signed over. Because different destination chains have different gas costs, their leaves will carry different executionFee values. A rational relayer always picks the leaf with the highest one, pocketing max(executionFee) - min(executionFee) at the user's expense on every execution. This is a direct, guaranteed extraction with zero risk to the relayer.

- The relayer can shop for the most permissive fee cap. The _checkFee function enforces totalFee <= maxFeeFixed + (maxFeeBps * inputAmount) / 10000, where each leaf has its own maxFeeFixed, maxFeeBps, and stableExchangeRate calibrated for its destination. A leaf targeting an expensive chain such as Ethereum mainnet will have a more generous cap than one targeting a cheap rollup. The relayer selects the leaf with the widest fee tolerance. A higher stableExchangeRate on that leaf further reduces the computed relayerFee inside _checkFee, compounding the leniency.

- The user's deposit is bridged to a chain they did not request. The funds arrive at the recipient address committed in the chosen leaf, which may differ from what the user intended if different leaves specify different recipients — plausible when the user has distinct receiving addresses per chain or uses smart contract wallets that may not be deployed at the same address on all chains. In the worst case, the user does not control the recipient address on the relayer-chosen chain.

- The message field passed through to SpokePool.deposit() can trigger arbitrary logic on the destination fill. If one leaf has an empty message while another encodes a complex swap or hook, the relayer can trigger actions the user did not authorize or cause a fill to revert on the wrong chain, forcing a slow refund process.

As a concrete scenario, consider a clone whose tree contains two SpokePool leaves: Leaf 0 targeting Arbitrum with executionFee = 0.5 USDC, maxFeeBps = 100 (1%), and maxFeeFixed = 0.5 USDC; and Leaf 1 targeting Ethereum mainnet with executionFee = 5 USDC, maxFeeBps = 500 (5%), and maxFeeFixed = 10 USDC. The signer authorizes inputAmount = 1000 and outputAmount = 950 intending Leaf 0. The relayer executes with Leaf 1: 5 USDC is taken as executionFee instead of 0.5 (4.5 USDC stolen directly), the _checkFee cap becomes 60 USDC instead of 10.5 USDC, and funds arrive on the mainnet instead of Arbitrum.

Consider including a commitment to the leaf identity in the signed struct, for example, by adding a paramsHash field (the keccak256 of the encoded SpokePoolDepositParams) to both the EXECUTE_DEPOSIT_TYPEHASH and the hash constructed in _verifySignature. This binds each signature to exactly one Merkle leaf, preventing cross-route replay while preserving the existing separation between committed route params and dynamic submitter data.

Update: Acknowledged, not resolved. However, the team added documentation for this limitation in pull request #1357. The team stated:

We decided that the counterfactual system will not be used in a way where there are multiple implementation type leafs on a given CounterfactualDeposit proxy clone. A need for multiple implementation types indicates a different route altogether, so a new CounterfactualDeposit proxy clone would be deployed for this route.

## Low Severity


<!-- body_text:end -->

## "Missing Zero-Address Checks"

finding_uid: "finding:e3fd8bbcadf837a6ab1421b0dc690243ae6b14f1d578cef941f2bf261e5411a4"
finding_id: null
title: "Missing Zero-Address Checks"
severity: "info"
status: "acknowledged"
vuln_group: "input_validation"
vuln_leaf: "input_validation.address_parameter"
engagement_id: "engagement:9c11d90eb45ddeaa90cddf471e250d6eec0d9660f6655ced141c07fcc145964d"
body_text_status: "present"
text_withheld: null
body_truncated: false
body_text_redactions: "{}"
text_attribution: null
text_license: null
text_license_url: null
text_source_url: null

<!-- body_text:start -->
### Missing Zero-Address Checks

When operations with address parameters are performed, it is crucial to ensure the address is not set to zero. Setting an address to zero is problematic because it has special burn/renounce semantics. This action should be handled by a separate function to prevent accidental loss of access during value or ownership transfers.

Throughout the codebase, multiple instances of missing zero-address checks were identified:

- The _directWithdrawer operation within the AdminWithdrawManager contract

- The _signer operation within the AdminWithdrawManager contract

- The _srcPeriphery operation within the CounterfactualDepositCCTP contract

- The counterfactualDepositImplementation operation within the CounterfactualDepositFactory contract

- The _execute(depositAddress, executeCalldata) operation within the CounterfactualDepositFactory contract

- The counterfactualDepositImplementation operation within the CounterfactualDepositFactory contract

- The _execute(depositAddress, executeCalldata) operation within the CounterfactualDepositFactory contract

- The counterfactualDepositImplementation operation within the CounterfactualDepositFactory contract

- The _execute(depositAddress, executeCalldata) operation within the CounterfactualDepositFactory contract

- The _oftSrcPeriphery operation within the CounterfactualDepositOFT contract

- The _spokePool operation within the CounterfactualDepositSpokePool contract

- The _signer operation within the CounterfactualDepositSpokePool contract

- The _wrappedNativeToken operation within the CounterfactualDepositSpokePool contract

Consider adding a zero address check before assigning a state variable.

Update: Acknowledged, not resolved. The team stated:

Incorrect configurations are always a risk, and we can’t check for every possible incorrect configuration. So we acknowledge with no change.


<!-- body_text:end -->

## "Function Visibility Overly Permissive"

finding_uid: "finding:eb827dc08265e3845226c2d4c8b3e83b67f05c967ea527a3dd23c56d9b057007"
finding_id: null
title: "Function Visibility Overly Permissive"
severity: "info"
status: "fixed"
vuln_group: "quality"
vuln_leaf: "quality.maintainability"
engagement_id: "engagement:9c11d90eb45ddeaa90cddf471e250d6eec0d9660f6655ced141c07fcc145964d"
body_text_status: "present"
text_withheld: null
body_truncated: false
body_text_redactions: "{}"
text_attribution: null
text_license: null
text_license_url: null
text_source_url: null

<!-- body_text:start -->
### Function Visibility Overly Permissive

Throughout the codebase, multiple instances of functions having overly permissive visibility were identified:

- The _depositForBurn function in CounterfactualDepositCCTP.sol with internal visibility could be limited to private.

- The execute function in CounterfactualDepositFactory.sol with public visibility could be limited to external.

- The _execute function in CounterfactualDepositFactory.sol with internal visibility could be limited to private.

- The _deposit function in CounterfactualDepositOFT.sol with internal visibility could be limited to private.

- The _checkFee function in CounterfactualDepositSpokePool.sol with internal visibility could be limited to private.

- The _verifySignature function in CounterfactualDepositSpokePool.sol with internal visibility could be limited to private.

To better convey the intended use of functions, consider changing a function's visibility to be only as permissive as required.

Update: Resolved in pull request #1348 at commit dd9d6cd.


<!-- body_text:end -->

