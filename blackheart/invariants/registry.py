"""Registry of executable invariant-engine targets.

Central place that maps a target name to its implementing class and groups the
*vulnerable* / *guarded* variants into differential pairs. Keeping the registry in
one module means the CLI, the tests, and any future campaign all agree on what is
executable, and adding a target is a single edit here.

Target kinds:
  * ``erc4626``  -- share accounting (``reference_targets``)
  * ``wrapper``  -- wrapper-share over a rebasing aToken (``wrapper_targets``)
  * ``oracle``   -- lending priced by a manipulable spot oracle (``attack_targets``)
  * ``permit``   -- single-use signed authorization (``attack_targets``)
  * ``proxy``    -- upgradeable initializer (``attack_targets``)

Each pair is (vulnerable, guarded): the engine must find an attacker-reachable
invariant violation in the first and none in the second. That contrast is the
non-vacuity control; ``differential`` runs it in one shot.
"""

from __future__ import annotations

from dataclasses import dataclass

from .attack_targets import (
    GuardedLendingPool,
    GuardedProxyVault,
    LendingPool,
    PermitToken,
    ProxyVault,
    SafePermitToken,
)
from .pq_targets import PQ_MIGRATION_TARGETS, PQ_TARGETS
from .liability_targets import GuardedTreasuryVault, TreasuryVault
from .bridge_targets import BridgeSpoke, GuardedBridgeSpoke
from .memory_targets import ButterRouter, GuardedButterRouter
from .grief_targets import (
    GasGriefing,
    GuardedGasGriefing,
    GuardedRateLimitBypass,
    GuardedSelectorClash,
    RateLimitBypass,
    SelectorClash,
)
from .multicall_targets import GuardedMulticallRouter, MulticallRouter
from .permit_targets import GuardedPermitFlow, PermitFlow
from .param_targets import CollateralMarket, GuardedCollateralMarket
from .math_targets import (
    GuardedIterationSolver,
    GuardedRoundingRoundTrip,
    IterationSolver,
    RoundingRoundTrip,
)
from ..financial.targets import (
    GuardedMechanismFeedback,
    GuardedValuationInconsistency,
    MechanismFeedback,
    ValuationInconsistency,
)
from .incident_targets import (
    BridgeRemoteCredit,
    GuardedBridgeRemoteCredit,
    GuardedNativeYieldMint,
    GuardedStakeRateGap,
    NativeYieldMint,
    StakeRateGap,
)
from .class_targets import (
    AccessRegistry,
    InputUnboundedBatch,
    InputUnboundedBatchGuarded,
    PrivDelegatecallUserTarget,
    PrivDelegatecallUserTargetGuarded,
    PrivGuardianUnpause,
    PrivGuardianUnpauseGuarded,
    PrivRoleEscalation,
    PrivRoleEscalationGuarded,
    PrivTwoStepOwnership,
    PrivTwoStepOwnershipGuarded,
    SigSpenderUnbound,
    SigSpenderUnboundGuarded,
    SigThresholdBypass,
    SigThresholdBypassGuarded,
    SigValueUnbound,
    SigValueUnboundGuarded,
    IdorTransfer,
    IdorTransferGuarded,
    AuthzAllowanceForgery,
    AuthzAllowanceForgeryGuarded,
    AuthzUncheckedSigner,
    AuthzUncheckedSignerGuarded,
    AuthzUnprotectedInit,
    AuthzUnprotectedInitGuarded,
    AuthzSelfCall,
    AuthzSelfCallGuarded,
    AuthzRoleConfusion,
    AuthzRoleConfusionGuarded,
    AuthzWrongActor,
    AuthzWrongActorGuarded,
    CallbackVault,
    GuardedAccessRegistry,
    GuardedCallbackVault,
)
from .flash_targets import FlashDrainMarket, GuardedFlashDrainMarket
from .liveness_targets import GuardedLivenessVault, LivenessDosVault
from .logic_targets import (
    ExpiringOffer,
    GuardedExpiringOffer,
    GuardedObjectStore,
    GuardedRoundingVault,
    ObjectStore,
    RoundingVault,
)
from .heartbeat_targets import (
    GuardedHeartbeatZero,
    GuardedRedeemZero,
    GuardedRepayZero,
    HeartbeatZero,
    RedeemZero,
    RepayZero,
)
from .hyperliquid_targets import (
    GuardedOutcomeMarket,
    GuardedPortfolioMarginLiquidation,
    GuardedPortfolioMarginSupply,
    GuardedQuestionMarket,
    OutcomeMarket,
    PortfolioMarginLiquidation,
    PortfolioMarginSupply,
    QuestionMarket,
)
from .proposer_targets import (
    ApproveZero,
    ClaimZeroReceiver,
    GuardedApproveZero,
    GuardedClaimZeroReceiver,
    GuardedProposerZero,
    ProposerZero,
)
from .quorum_targets import (
    ApproveSelfContract,
    GuardedApproveSelfContract,
    GuardedQuorumZero,
    GuardedWithdrawZeroReceiver,
    QuorumZero,
    WithdrawZeroReceiver,
)
from .receiver_targets import (
    BorrowZero,
    DepositZeroReceiver,
    GuardedBorrowZero,
    GuardedDepositZeroReceiver,
    GuardedSelfTransfer,
    SelfTransfer,
)
from .redeem_targets import (
    BorrowZeroOnBehalf,
    GuardedBorrowZeroOnBehalf,
    GuardedRedeemZeroReceiver,
    GuardedStakeZeroRewards,
    RedeemZeroReceiver,
    StakeZeroRewards,
)
from .reference_targets import SafeVault, VulnerableVault
from .wrapper_targets import GuardedWrapper, WrapperTarget
from .defi_targets import (
    CrossDomainBridge,
    DecimalVault,
    Governor,
    GuardedCrossDomainBridge,
    GuardedDecimalVault,
    GuardedGovernor,
    GuardedLiquidator,
    GuardedProxyStorage,
    GuardedRewardPool,
    GuardedSilentFailBridge,
    GuardedSlippageAmm,
    Liquidator,
    ProxyStorage,
    RewardPool,
    SilentFailBridge,
    SlippageAmm,
)
from .executor_targets import (
    DecimalsZero,
    ExecutorZero,
    GuardedDecimalsZero,
    GuardedExecutorZero,
    GuardedRepayZeroOnBehalf,
    RepayZeroOnBehalf,
)
from .fee_targets import FeeOnTransferVault, GuardedFeeOnTransferVault
from .deep_targets import (
    AllowanceReuseToken,
    GuardedAllowanceReuseToken,
    GuardedOracleStalenessMarket,
    GuardedReadOnlyReentrancyVault,
    OracleStalenessMarket,
    ReadOnlyReentrancyVault,
)
from .more_targets import (
    GuardedSignatureMalleabilityToken,
    GuardedUnboundedLoopDistributor,
    GuardedUncheckedUnderflowToken,
    SignatureMalleabilityToken,
    UnboundedLoopDistributor,
    UncheckedUnderflowToken,
)
from .collateral_targets import (
    BorrowZeroCollateral,
    DepositZeroAssetsFee,
    GuardedBorrowZeroCollateral,
    GuardedDepositZeroAssetsFee,
    GuardedVoteZeroWeight,
    VoteZeroWeight,
)
from .accounting_targets import GuardedLedgerDesync, LedgerDesync
from .credit_loop_targets import CreditLoop, GuardedCreditLoop
from .compose_targets import (
    DelegateStorageOverwrite,
    GuardedDelegateStorageOverwrite,
    GuardedUnguardedRate,
    GuardedZeroPriceRepay,
    UnguardedRate,
    ZeroPriceRepay,
)
from .cooldown_targets import (
    GuardedOracleFutureTimestamp,
    GuardedStakeZeroCooldown,
    GuardedWithdrawZeroPosition,
    OracleFutureTimestamp,
    StakeZeroCooldown,
    WithdrawZeroPosition,
)
from .custody_targets import (
    DoubleCollateral,
    ERC721CallbackReentrancy,
    GuardedDoubleCollateral,
    GuardedERC721CallbackReentrancy,
    GuardedNonOwnerSignature,
    NonOwnerSignature,
)
from .destroy_targets import (
    ERC1155BatchReentrancy,
    GuardedERC1155BatchReentrancy,
    GuardedNoTimelock,
    GuardedSelfdestructForcedBalance,
    NoTimelock,
    SelfdestructForcedBalance,
)
from .entropy_targets import (
    GuardedIncompleteRound,
    GuardedWeakRandomness,
    GuardedZeroDeadlinePermit,
    IncompleteRound,
    WeakRandomness,
    ZeroDeadlinePermit,
)
from .escrow_targets import (
    DelegatecallLoopReentrancy,
    EscrowReleaseWrongParty,
    GuardedDelegatecallLoopReentrancy,
    GuardedEscrowReleaseWrongParty,
    GuardedUnstakeWithoutStake,
    UnstakeWithoutStake,
)
from .eta_targets import (
    EtaZero,
    GuardedEtaZero,
    GuardedRepayOnBehalfOf,
    GuardedZeroSharesWithdraw,
    RepayOnBehalfOf,
    ZeroSharesWithdraw,
)
from .order_targets import (
    ApproveRace,
    GuardedApproveRace,
    GuardedRefundReplay,
    GuardedRoundedDownFee,
    RefundReplay,
    RoundedDownFee,
)
from .payout_targets import (
    ArbitraryCall,
    ClaimBeforeCliff,
    GuardedArbitraryCall,
    GuardedClaimBeforeCliff,
    GuardedLosingSidePayout,
    LosingSidePayout,
)
from .market_targets import (
    AmmFirstDepositorDonation,
    EcrecoverZeroSigner,
    GuardedAmmFirstDepositorDonation,
    GuardedEcrecoverZeroSigner,
    GuardedUncheckedMulOverflow,
    UncheckedMulOverflow,
)
from .fromzero_targets import (
    DepositSelfReceiver,
    GuardedDepositSelfReceiver,
    GuardedTransferFromZero,
    GuardedUnstakeZero,
    TransferFromZero,
    UnstakeZero,
)
from .guard_targets import (
    GuardedNativeReceiveReentrancy,
    GuardedStaleRateWrapper,
    GuardedUnguardedUpgrade,
    NativeReceiveReentrancy,
    StaleRateWrapper,
    UnguardedUpgrade,
)
from .boundary_targets import (
    CrossContractReporterSpoof,
    GuardedCrossContractReporterSpoof,
    GuardedOracleTwapFallback,
    GuardedSignatureDomainCollision,
    OracleTwapFallback,
    SignatureDomainCollision,
)
from .preview_targets import (
    GetterLeak,
    GuardedGetterLeak,
    GuardedPreviewMismatch,
    GuardedRoundZero,
    PreviewMismatch,
    RoundZero,
)
from .regression_targets import (
    DepositArbitraryReceiver,
    GuardedDepositArbitraryReceiver,
    GuardedLiquidateZeroDebt,
    GuardedRoundRegression,
    LiquidateZeroDebt,
    RoundRegression,
)
from .renounce_targets import (
    GuardedRenounceOwnership,
    GuardedSelfLiquidation,
    GuardedZeroBurn,
    RenounceOwnership,
    SelfLiquidation,
    ZeroBurn,
)
from .voting_targets import (
    ClaimZeroStake,
    GuardedClaimZeroStake,
    GuardedTransferToSelfContract,
    GuardedVotingPeriodZero,
    TransferToSelfContract,
    VotingPeriodZero,
)
from .zero_targets import (
    DerivedPriceDecimals,
    GuardedDerivedPriceDecimals,
    GuardedZeroBid,
    GuardedZeroDeposit,
    ZeroBid,
    ZeroDeposit,
)
from .supply_targets import (
    ExecuteStaleEta,
    GuardedExecuteStaleEta,
    GuardedStakingWithdrawZeroReceiver,
    GuardedSupplyZero,
    StakingWithdrawZeroReceiver,
    SupplyZero,
)
from .tolerance_targets import (
    GuardedMaxDepositBypass,
    GuardedProxySelfdestruct,
    GuardedTimestampTolerance,
    MaxDepositBypass,
    ProxySelfdestruct,
    TimestampTolerance,
)
from .trust_targets import (
    FacetStorageCollision,
    GovernanceDoubleExecution,
    GuardedFacetStorageCollision,
    GuardedGovernanceDoubleExecution,
    GuardedTxOriginAuth,
    TxOriginAuth,
)
from .edge_targets import (
    GuardedLiquidationOverpay,
    GuardedOracleDecimalMismatch,
    GuardedPermitDeadlineBypass,
    LiquidationOverpay,
    OracleDecimalMismatch,
    PermitDeadlineBypass,
)
from .flow_targets import (
    CrossChainSignatureReplay,
    CrossFunctionReentrancyVault,
    GuardedCrossChainSignatureReplay,
    GuardedCrossFunctionReentrancyVault,
    GuardedRewardDoubleClaim,
    RewardDoubleClaim,
)
from .mev_targets import GuardedSandwichPool, SandwichPool
from .multicontract_targets import (
    GuardedStrategyVault,
    GuardedTrustingMarket,
    StrategyVault,
    TrustingMarket,
)
from .mcp_targets import (
    AudienceConfusedVerifier,
    ConsentBypass,
    CorsResource,
    GuardedAudienceVerifier,
    GuardedConsentBypass,
    GuardedCorsResource,
    GuardedScopeOverreach,
    GuardedTenantDisclosure,
    ScopeOverreach,
    TenantDisclosure,
)
from .seize_targets import (
    GuardedLiquidateZeroSeize,
    GuardedOracleAnswerNegative,
    GuardedWithdrawZeroOwner,
    LiquidateZeroSeize,
    OracleAnswerNegative,
    WithdrawZeroOwner,
)
from .settlement_targets import (
    CrossChainDeposit,
    EgressRetry,
    GuardedCrossChainDeposit,
    GuardedEgressRetry,
    GuardedThresholdSigning,
    ThresholdSigning,
)


@dataclass(frozen=True)
class TargetSpec:
    name: str
    kind: str
    cls: type
    guarded: bool = False


# Ordered so a differential pair's two members are adjacent.
TARGET_SPECS: list[TargetSpec] = [
    TargetSpec("vulnerable", "erc4626", VulnerableVault),
    TargetSpec("safe", "erc4626", SafeVault, guarded=True),
    TargetSpec("flash-atomic-drain", "flash-atomic", FlashDrainMarket),
    TargetSpec("flash-atomic-drain-guarded", "flash-atomic", GuardedFlashDrainMarket,
               guarded=True),
    TargetSpec("liveness-dos", "liveness-dos", LivenessDosVault),
    TargetSpec("liveness-dos-guarded", "liveness-dos", GuardedLivenessVault, guarded=True),
    TargetSpec("unchecked-underflow", "erc4626", UncheckedUnderflowToken),
    TargetSpec("unchecked-underflow-guarded", "erc4626", GuardedUncheckedUnderflowToken, guarded=True),
    TargetSpec("unchecked-mul-overflow", "erc4626", UncheckedMulOverflow),
    TargetSpec("unchecked-mul-overflow-guarded", "erc4626", GuardedUncheckedMulOverflow, guarded=True),
    TargetSpec("wrapper", "wrapper", WrapperTarget),
    TargetSpec("wrapper-guarded", "wrapper", GuardedWrapper, guarded=True),
    TargetSpec("wrapper-stale-rate", "wrapper", StaleRateWrapper),
    TargetSpec("wrapper-stale-rate-guarded", "wrapper", GuardedStaleRateWrapper, guarded=True),
    TargetSpec("lending-oracle", "oracle", LendingPool),
    TargetSpec("lending-oracle-guarded", "oracle", GuardedLendingPool, guarded=True),
    TargetSpec("oracle-staleness", "oracle", OracleStalenessMarket),
    TargetSpec("oracle-staleness-guarded", "oracle", GuardedOracleStalenessMarket, guarded=True),
    TargetSpec("oracle-twap-fallback", "oracle", OracleTwapFallback),
    TargetSpec("oracle-twap-fallback-guarded", "oracle", GuardedOracleTwapFallback, guarded=True),
    TargetSpec("oracle-zero-price", "oracle", ZeroPriceRepay),
    TargetSpec("oracle-zero-price-guarded", "oracle", GuardedZeroPriceRepay, guarded=True),
    TargetSpec("permit-replay", "permit", PermitToken),
    TargetSpec("permit-guarded", "permit", SafePermitToken, guarded=True),
    TargetSpec("allowance-reuse", "permit", AllowanceReuseToken),
    TargetSpec("allowance-reuse-guarded", "permit", GuardedAllowanceReuseToken, guarded=True),
    TargetSpec("signature-malleability", "permit", SignatureMalleabilityToken),
    TargetSpec("signature-malleability-guarded", "permit", GuardedSignatureMalleabilityToken, guarded=True),
    TargetSpec("permit-deadline-bypass", "permit", PermitDeadlineBypass),
    TargetSpec("permit-deadline-bypass-guarded", "permit", GuardedPermitDeadlineBypass, guarded=True),
    TargetSpec("signature-domain-collision", "permit", SignatureDomainCollision),
    TargetSpec("signature-domain-collision-guarded", "permit",
               GuardedSignatureDomainCollision, guarded=True),
    TargetSpec("proxy-initializer", "proxy", ProxyVault),
    TargetSpec("proxy-guarded", "proxy", GuardedProxyVault, guarded=True),
    TargetSpec("proxy-unguarded-upgrade", "proxy", UnguardedUpgrade),
    TargetSpec("proxy-unguarded-upgrade-guarded", "proxy", GuardedUnguardedUpgrade, guarded=True),
    TargetSpec("arbitrary-call", "proxy", ArbitraryCall),
    TargetSpec("arbitrary-call-guarded", "proxy", GuardedArbitraryCall, guarded=True),
    TargetSpec("delegatecall-storage-overwrite", "proxy", DelegateStorageOverwrite),
    TargetSpec("delegatecall-storage-overwrite-guarded", "proxy",
               GuardedDelegateStorageOverwrite, guarded=True),
    TargetSpec("callback-reentrancy", "reentrancy", CallbackVault),
    TargetSpec("callback-guarded", "reentrancy", GuardedCallbackVault, guarded=True),
    TargetSpec("readonly-reentrancy", "reentrancy", ReadOnlyReentrancyVault),
    TargetSpec("readonly-reentrancy-guarded", "reentrancy", GuardedReadOnlyReentrancyVault, guarded=True),
    TargetSpec("cross-function-reentrancy", "reentrancy", CrossFunctionReentrancyVault),
    TargetSpec("cross-function-reentrancy-guarded", "reentrancy",
               GuardedCrossFunctionReentrancyVault, guarded=True),
    TargetSpec("native-receive-reentrancy", "reentrancy", NativeReceiveReentrancy),
    TargetSpec("native-receive-reentrancy-guarded", "reentrancy",
               GuardedNativeReceiveReentrancy, guarded=True),
    TargetSpec("erc721-callback-reentrancy", "reentrancy", ERC721CallbackReentrancy),
    TargetSpec("erc721-callback-reentrancy-guarded", "reentrancy",
               GuardedERC721CallbackReentrancy, guarded=True),
    TargetSpec("cross-contract-oracle", "cross-contract", TrustingMarket),
    TargetSpec("cross-contract-oracle-guarded", "cross-contract",
               GuardedTrustingMarket, guarded=True),
    TargetSpec("reporter-spoof", "cross-contract", CrossContractReporterSpoof),
    TargetSpec("reporter-spoof-guarded", "cross-contract",
               GuardedCrossContractReporterSpoof, guarded=True),
    TargetSpec("cross-protocol-strategy", "cross-protocol", StrategyVault),
    TargetSpec("cross-protocol-strategy-guarded", "cross-protocol",
               GuardedStrategyVault, guarded=True),
    TargetSpec("cross-protocol-unguarded-rate", "cross-protocol", UnguardedRate),
    TargetSpec("cross-protocol-unguarded-rate-guarded", "cross-protocol",
               GuardedUnguardedRate, guarded=True),
    TargetSpec("access-control", "access-control", AccessRegistry),
    TargetSpec("access-guarded", "access-control", GuardedAccessRegistry, guarded=True),
    TargetSpec("authz-wrong-actor", "access-control", AuthzWrongActor),
    TargetSpec("authz-wrong-actor-guarded", "access-control",
               AuthzWrongActorGuarded, guarded=True),
    TargetSpec("authz-self-call", "access-control", AuthzSelfCall),
    TargetSpec("authz-self-call-guarded", "access-control",
               AuthzSelfCallGuarded, guarded=True),
    TargetSpec("authz-role-confusion", "access-control", AuthzRoleConfusion),
    TargetSpec("authz-role-confusion-guarded", "access-control",
               AuthzRoleConfusionGuarded, guarded=True),
    TargetSpec("authz-unprotected-init", "access-control",
               AuthzUnprotectedInit),
    TargetSpec("authz-unprotected-init-guarded", "access-control",
               AuthzUnprotectedInitGuarded, guarded=True),
    TargetSpec("authz-allowance-forgery", "access-control",
               AuthzAllowanceForgery),
    TargetSpec("authz-allowance-forgery-guarded", "access-control",
               AuthzAllowanceForgeryGuarded, guarded=True),
    TargetSpec("authz-unchecked-signer", "access-control",
               AuthzUncheckedSigner),
    TargetSpec("authz-unchecked-signer-guarded", "access-control",
               AuthzUncheckedSignerGuarded, guarded=True),
    TargetSpec("idor-transfer", "access-control", IdorTransfer),
    TargetSpec("idor-transfer-guarded", "access-control",
               IdorTransferGuarded, guarded=True),
    TargetSpec("sig-value-unbound", "permit", SigValueUnbound),
    TargetSpec("sig-value-unbound-guarded", "permit", SigValueUnboundGuarded, guarded=True),
    TargetSpec("sig-spender-unbound", "permit", SigSpenderUnbound),
    TargetSpec("sig-spender-unbound-guarded", "permit", SigSpenderUnboundGuarded, guarded=True),
    TargetSpec("sig-threshold-bypass", "permit", SigThresholdBypass),
    TargetSpec("sig-threshold-bypass-guarded", "permit", SigThresholdBypassGuarded, guarded=True),
    TargetSpec("input-unbounded-batch", "griefing", InputUnboundedBatch),
    TargetSpec("input-unbounded-batch-guarded", "griefing", InputUnboundedBatchGuarded, guarded=True),
    TargetSpec("priv-guardian-unpause", "proxy", PrivGuardianUnpause),
    TargetSpec("priv-guardian-unpause-guarded", "proxy", PrivGuardianUnpauseGuarded, guarded=True),
    TargetSpec("priv-delegatecall-user-target", "proxy", PrivDelegatecallUserTarget),
    TargetSpec("priv-delegatecall-user-target-guarded", "proxy", PrivDelegatecallUserTargetGuarded, guarded=True),
    TargetSpec("priv-role-escalation", "proxy", PrivRoleEscalation),
    TargetSpec("priv-role-escalation-guarded", "proxy", PrivRoleEscalationGuarded, guarded=True),
    TargetSpec("priv-two-step-ownership", "proxy", PrivTwoStepOwnership),
    TargetSpec("priv-two-step-ownership-guarded", "proxy", PrivTwoStepOwnershipGuarded, guarded=True),
    TargetSpec("tx-origin-auth", "access-control", TxOriginAuth),
    TargetSpec("tx-origin-auth-guarded", "access-control", GuardedTxOriginAuth, guarded=True),
    TargetSpec("ecrecover-zero-signer", "access-control", EcrecoverZeroSigner),
    TargetSpec("ecrecover-zero-signer-guarded", "access-control",
               GuardedEcrecoverZeroSigner, guarded=True),
    TargetSpec("rounding-precision", "rounding", RoundingVault),
    TargetSpec("rounding-guarded", "rounding", GuardedRoundingVault, guarded=True),
    TargetSpec("rounding-fee-ceil", "rounding", RoundedDownFee),
    TargetSpec("rounding-fee-ceil-guarded", "rounding", GuardedRoundedDownFee, guarded=True),
    TargetSpec("math-iteration", "math-iteration", IterationSolver),
    TargetSpec("math-iteration-guarded", "math-iteration",
               GuardedIterationSolver, guarded=True),
    TargetSpec("math-rounding", "math-rounding", RoundingRoundTrip),
    TargetSpec("math-rounding-guarded", "math-rounding",
               GuardedRoundingRoundTrip, guarded=True),
    TargetSpec("timing-expiry", "timing", ExpiringOffer),
    TargetSpec("timing-guarded", "timing", GuardedExpiringOffer, guarded=True),
    TargetSpec("timing-cliff", "timing", ClaimBeforeCliff),
    TargetSpec("timing-cliff-guarded", "timing", GuardedClaimBeforeCliff, guarded=True),
    TargetSpec("approve-race", "timing", ApproveRace),
    TargetSpec("approve-race-guarded", "timing", GuardedApproveRace, guarded=True),
    TargetSpec("info-disclosure", "info", ObjectStore),
    TargetSpec("info-guarded", "info", GuardedObjectStore, guarded=True),
    TargetSpec("hl-pm-supply", "portfolio-margin", PortfolioMarginSupply),
    TargetSpec("hl-pm-supply-guarded", "portfolio-margin",
               GuardedPortfolioMarginSupply, guarded=True),
    TargetSpec("hl-pm-liquidation", "portfolio-margin", PortfolioMarginLiquidation),
    TargetSpec("hl-pm-liquidation-guarded", "portfolio-margin",
               GuardedPortfolioMarginLiquidation, guarded=True),
    TargetSpec("portfolio-margin-double-collateral", "portfolio-margin", DoubleCollateral),
    TargetSpec("portfolio-margin-double-collateral-guarded", "portfolio-margin",
               GuardedDoubleCollateral, guarded=True),
    TargetSpec("liquidation-overpay", "portfolio-margin", LiquidationOverpay),
    TargetSpec("liquidation-overpay-guarded", "portfolio-margin",
               GuardedLiquidationOverpay, guarded=True),
    TargetSpec("hl-outcome", "outcome", OutcomeMarket),
    TargetSpec("hl-outcome-guarded", "outcome", GuardedOutcomeMarket, guarded=True),
    TargetSpec("hl-question", "outcome", QuestionMarket),
    TargetSpec("hl-question-guarded", "outcome", GuardedQuestionMarket, guarded=True),
    TargetSpec("outcome-losing-side-payout", "outcome", LosingSidePayout),
    TargetSpec("outcome-losing-side-payout-guarded", "outcome",
               GuardedLosingSidePayout, guarded=True),
    TargetSpec("ledger-desync", "ledger-desync", LedgerDesync),
    TargetSpec("ledger-desync-guarded", "ledger-desync", GuardedLedgerDesync, guarded=True),
    TargetSpec("credit-loop", "credit-loop", CreditLoop),
    TargetSpec("credit-loop-guarded", "credit-loop", GuardedCreditLoop, guarded=True),
    TargetSpec("cross-chain-replay", "cross-chain", CrossDomainBridge),
    TargetSpec("cross-chain-guarded", "cross-chain", GuardedCrossDomainBridge, guarded=True),
    TargetSpec("cross-chain-signature-replay", "cross-chain", CrossChainSignatureReplay),
    TargetSpec("cross-chain-signature-replay-guarded", "cross-chain",
               GuardedCrossChainSignatureReplay, guarded=True),
    TargetSpec("amm-slippage", "amm", SlippageAmm),
    TargetSpec("amm-guarded", "amm", GuardedSlippageAmm, guarded=True),
    TargetSpec("amm-first-depositor-donation", "amm", AmmFirstDepositorDonation),
    TargetSpec("amm-first-depositor-donation-guarded", "amm",
               GuardedAmmFirstDepositorDonation, guarded=True),
    TargetSpec("silent-transfer-failure", "silent-transfer", SilentFailBridge),
    TargetSpec("silent-transfer-guarded", "silent-transfer", GuardedSilentFailBridge, guarded=True),
    TargetSpec("fee-on-transfer", "silent-transfer", FeeOnTransferVault),
    TargetSpec("fee-on-transfer-guarded", "silent-transfer", GuardedFeeOnTransferVault, guarded=True),
    TargetSpec("flashloan-governance", "governance", Governor),
    TargetSpec("flashloan-governance-guarded", "governance", GuardedGovernor, guarded=True),
    TargetSpec("governance-double-execution", "governance", GovernanceDoubleExecution),
    TargetSpec("governance-double-execution-guarded", "governance",
               GuardedGovernanceDoubleExecution, guarded=True),
    TargetSpec("griefing-dos", "griefing", Liquidator),
    TargetSpec("griefing-guarded", "griefing", GuardedLiquidator, guarded=True),
    TargetSpec("unbounded-loop-dos", "griefing", UnboundedLoopDistributor),
    TargetSpec("unbounded-loop-dos-guarded", "griefing", GuardedUnboundedLoopDistributor, guarded=True),
    TargetSpec("reward-manipulation", "reward", RewardPool),
    TargetSpec("reward-guarded", "reward", GuardedRewardPool, guarded=True),
    TargetSpec("reward-double-claim", "reward", RewardDoubleClaim),
    TargetSpec("reward-double-claim-guarded", "reward", GuardedRewardDoubleClaim, guarded=True),
    TargetSpec("storage-collision", "storage-collision", ProxyStorage),
    TargetSpec("storage-guarded", "storage-collision", GuardedProxyStorage, guarded=True),
    TargetSpec("facet-storage-collision", "storage-collision", FacetStorageCollision),
    TargetSpec("facet-storage-collision-guarded", "storage-collision",
               GuardedFacetStorageCollision, guarded=True),
    TargetSpec("decimals-mismatch", "decimals", DecimalVault),
    TargetSpec("decimals-guarded", "decimals", GuardedDecimalVault, guarded=True),
    TargetSpec("oracle-decimals-mismatch", "decimals", OracleDecimalMismatch),
    TargetSpec("oracle-decimals-mismatch-guarded", "decimals",
               GuardedOracleDecimalMismatch, guarded=True),
    TargetSpec("sandwich-slippage", "ordering", SandwichPool),
    TargetSpec("sandwich-guarded", "ordering", GuardedSandwichPool, guarded=True),
    TargetSpec("mcp-cors", "mcp-cors", CorsResource),
    TargetSpec("mcp-cors-guarded", "mcp-cors", GuardedCorsResource, guarded=True),
    TargetSpec("mcp-audience", "mcp-audience", AudienceConfusedVerifier),
    TargetSpec("mcp-audience-guarded", "mcp-audience", GuardedAudienceVerifier,
               guarded=True),
    TargetSpec("mcp-consent", "mcp-consent", ConsentBypass),
    TargetSpec("mcp-consent-guarded", "mcp-consent", GuardedConsentBypass,
               guarded=True),
    TargetSpec("mcp-tenant", "mcp-tenant", TenantDisclosure),
    TargetSpec("mcp-tenant-guarded", "mcp-tenant", GuardedTenantDisclosure,
               guarded=True),
    TargetSpec("mcp-scope", "mcp-scope", ScopeOverreach),
    TargetSpec("mcp-scope-guarded", "mcp-scope", GuardedScopeOverreach,
               guarded=True),
    TargetSpec("cross-chain-deposit", "settlement", CrossChainDeposit),
    TargetSpec("cross-chain-deposit-guarded", "settlement",
               GuardedCrossChainDeposit, guarded=True),
    TargetSpec("egress-retry", "settlement", EgressRetry),
    TargetSpec("egress-retry-guarded", "settlement", GuardedEgressRetry, guarded=True),
    TargetSpec("settlement-refund-replay", "settlement", RefundReplay),
    TargetSpec("settlement-refund-replay-guarded", "settlement",
               GuardedRefundReplay, guarded=True),
    TargetSpec("threshold-signing", "threshold", ThresholdSigning),
    TargetSpec("threshold-signing-guarded", "threshold", GuardedThresholdSigning,
               guarded=True),
    TargetSpec("threshold-non-owner", "threshold", NonOwnerSignature),
    TargetSpec("threshold-non-owner-guarded", "threshold",
               GuardedNonOwnerSignature, guarded=True),
    TargetSpec("weak-randomness", "randomness", WeakRandomness),
    TargetSpec("weak-randomness-guarded", "randomness", GuardedWeakRandomness, guarded=True),
    TargetSpec("oracle-incomplete-round", "oracle", IncompleteRound),
    TargetSpec("oracle-incomplete-round-guarded", "oracle",
               GuardedIncompleteRound, guarded=True),
    TargetSpec("permit-zero-deadline", "permit", ZeroDeadlinePermit),
    TargetSpec("permit-zero-deadline-guarded", "permit",
               GuardedZeroDeadlinePermit, guarded=True),
    TargetSpec("selfdestruct-forced-balance", "forced-balance", SelfdestructForcedBalance),
    TargetSpec("selfdestruct-forced-balance-guarded", "forced-balance",
               GuardedSelfdestructForcedBalance, guarded=True),
    TargetSpec("erc1155-batch-reentrancy", "reentrancy", ERC1155BatchReentrancy),
    TargetSpec("erc1155-batch-reentrancy-guarded", "reentrancy",
               GuardedERC1155BatchReentrancy, guarded=True),
    TargetSpec("governance-no-timelock", "governance", NoTimelock),
    TargetSpec("governance-no-timelock-guarded", "governance",
               GuardedNoTimelock, guarded=True),
    TargetSpec("proxy-selfdestruct", "proxy", ProxySelfdestruct),
    TargetSpec("proxy-selfdestruct-guarded", "proxy",
               GuardedProxySelfdestruct, guarded=True),
    TargetSpec("erc4626-max-deposit-bypass", "erc4626", MaxDepositBypass),
    TargetSpec("erc4626-max-deposit-bypass-guarded", "erc4626",
               GuardedMaxDepositBypass, guarded=True),
    TargetSpec("timing-tolerance", "timing", TimestampTolerance),
    TargetSpec("timing-tolerance-guarded", "timing",
               GuardedTimestampTolerance, guarded=True),
    TargetSpec("erc4626-preview-mismatch", "erc4626", PreviewMismatch),
    TargetSpec("erc4626-preview-mismatch-guarded", "erc4626",
               GuardedPreviewMismatch, guarded=True),
    TargetSpec("info-getter-leak", "info", GetterLeak),
    TargetSpec("info-getter-leak-guarded", "info", GuardedGetterLeak, guarded=True),
    TargetSpec("oracle-round-zero", "oracle", RoundZero),
    TargetSpec("oracle-round-zero-guarded", "oracle", GuardedRoundZero, guarded=True),
    TargetSpec("erc20-zero-burn", "silent-transfer", ZeroBurn),
    TargetSpec("erc20-zero-burn-guarded", "silent-transfer", GuardedZeroBurn, guarded=True),
    TargetSpec("self-liquidation", "portfolio-margin", SelfLiquidation),
    TargetSpec("self-liquidation-guarded", "portfolio-margin",
               GuardedSelfLiquidation, guarded=True),
    TargetSpec("access-control-renounce", "access-control", RenounceOwnership),
    TargetSpec("access-control-renounce-guarded", "access-control",
               GuardedRenounceOwnership, guarded=True),
    TargetSpec("delegatecall-loop-reentrancy", "reentrancy",
               DelegatecallLoopReentrancy),
    TargetSpec("delegatecall-loop-reentrancy-guarded", "reentrancy",
               GuardedDelegatecallLoopReentrancy, guarded=True),
    TargetSpec("staking-unstake-without-stake", "reward", UnstakeWithoutStake),
    TargetSpec("staking-unstake-without-stake-guarded", "reward",
               GuardedUnstakeWithoutStake, guarded=True),
    TargetSpec("escrow-release-wrong-party", "settlement", EscrowReleaseWrongParty),
    TargetSpec("escrow-release-wrong-party-guarded", "settlement",
               GuardedEscrowReleaseWrongParty, guarded=True),
    TargetSpec("vault-zero-deposit", "erc4626", ZeroDeposit),
    TargetSpec("vault-zero-deposit-guarded", "erc4626", GuardedZeroDeposit, guarded=True),
    TargetSpec("auction-zero-bid", "settlement", ZeroBid),
    TargetSpec("auction-zero-bid-guarded", "settlement", GuardedZeroBid, guarded=True),
    TargetSpec("oracle-derived-decimals", "decimals", DerivedPriceDecimals),
    TargetSpec("oracle-derived-decimals-guarded", "decimals",
               GuardedDerivedPriceDecimals, guarded=True),
    TargetSpec("lending-repay-onbehalfof", "portfolio-margin", RepayOnBehalfOf),
    TargetSpec("lending-repay-onbehalfof-guarded", "portfolio-margin",
               GuardedRepayOnBehalfOf, guarded=True),
    TargetSpec("vault-withdraw-zero-shares", "erc4626", ZeroSharesWithdraw),
    TargetSpec("vault-withdraw-zero-shares-guarded", "erc4626",
               GuardedZeroSharesWithdraw, guarded=True),
    TargetSpec("governance-eta-zero", "governance", EtaZero),
    TargetSpec("governance-eta-zero-guarded", "governance", GuardedEtaZero, guarded=True),
    TargetSpec("vault-deposit-zero-receiver", "erc4626", DepositZeroReceiver),
    TargetSpec("vault-deposit-zero-receiver-guarded", "erc4626",
               GuardedDepositZeroReceiver, guarded=True),
    TargetSpec("erc20-self-transfer", "silent-transfer", SelfTransfer),
    TargetSpec("erc20-self-transfer-guarded", "silent-transfer",
               GuardedSelfTransfer, guarded=True),
    TargetSpec("lending-borrow-zero", "portfolio-margin", BorrowZero),
    TargetSpec("lending-borrow-zero-guarded", "portfolio-margin",
               GuardedBorrowZero, guarded=True),
    TargetSpec("vault-redeem-zero-assets", "erc4626", RedeemZero),
    TargetSpec("vault-redeem-zero-assets-guarded", "erc4626",
               GuardedRedeemZero, guarded=True),
    TargetSpec("lending-repay-zero", "portfolio-margin", RepayZero),
    TargetSpec("lending-repay-zero-guarded", "portfolio-margin",
               GuardedRepayZero, guarded=True),
    TargetSpec("oracle-heartbeat-zero", "oracle", HeartbeatZero),
    TargetSpec("oracle-heartbeat-zero-guarded", "oracle",
               GuardedHeartbeatZero, guarded=True),
    TargetSpec("erc20-transfer-self-contract", "silent-transfer",
               TransferToSelfContract),
    TargetSpec("erc20-transfer-self-contract-guarded", "silent-transfer",
               GuardedTransferToSelfContract, guarded=True),
    TargetSpec("staking-claim-zero-stake", "reward", ClaimZeroStake),
    TargetSpec("staking-claim-zero-stake-guarded", "reward",
               GuardedClaimZeroStake, guarded=True),
    TargetSpec("governance-voting-period-zero", "governance", VotingPeriodZero),
    TargetSpec("governance-voting-period-zero-guarded", "governance",
               GuardedVotingPeriodZero, guarded=True),
    TargetSpec("vault-deposit-arbitrary-receiver", "erc4626",
               DepositArbitraryReceiver),
    TargetSpec("vault-deposit-arbitrary-receiver-guarded", "erc4626",
               GuardedDepositArbitraryReceiver, guarded=True),
    TargetSpec("lending-liquidate-zero-debt", "portfolio-margin",
               LiquidateZeroDebt),
    TargetSpec("lending-liquidate-zero-debt-guarded", "portfolio-margin",
               GuardedLiquidateZeroDebt, guarded=True),
    TargetSpec("oracle-round-regression", "oracle", RoundRegression),
    TargetSpec("oracle-round-regression-guarded", "oracle",
               GuardedRoundRegression, guarded=True),
    TargetSpec("vault-withdraw-zero-receiver", "erc4626",
               WithdrawZeroReceiver),
    TargetSpec("vault-withdraw-zero-receiver-guarded", "erc4626",
               GuardedWithdrawZeroReceiver, guarded=True),
    TargetSpec("governance-quorum-zero", "governance", QuorumZero),
    TargetSpec("governance-quorum-zero-guarded", "governance",
               GuardedQuorumZero, guarded=True),
    TargetSpec("erc20-approve-self-contract", "silent-transfer",
               ApproveSelfContract),
    TargetSpec("erc20-approve-self-contract-guarded", "silent-transfer",
               GuardedApproveSelfContract, guarded=True),
    TargetSpec("lending-repay-zero-onbehalf", "portfolio-margin",
               RepayZeroOnBehalf),
    TargetSpec("lending-repay-zero-onbehalf-guarded", "portfolio-margin",
               GuardedRepayZeroOnBehalf, guarded=True),
    TargetSpec("governance-executor-zero", "governance", ExecutorZero),
    TargetSpec("governance-executor-zero-guarded", "governance",
               GuardedExecutorZero, guarded=True),
    TargetSpec("oracle-decimals-zero", "oracle", DecimalsZero),
    TargetSpec("oracle-decimals-zero-guarded", "oracle",
               GuardedDecimalsZero, guarded=True),
    TargetSpec("erc20-transfer-from-zero", "silent-transfer",
               TransferFromZero),
    TargetSpec("erc20-transfer-from-zero-guarded", "silent-transfer",
               GuardedTransferFromZero, guarded=True),
    TargetSpec("staking-unstake-zero", "reward", UnstakeZero),
    TargetSpec("staking-unstake-zero-guarded", "reward",
               GuardedUnstakeZero, guarded=True),
    TargetSpec("vault-deposit-self-receiver", "erc4626",
               DepositSelfReceiver),
    TargetSpec("vault-deposit-self-receiver-guarded", "erc4626",
               GuardedDepositSelfReceiver, guarded=True),
    TargetSpec("lending-borrow-zero-onbehalf", "portfolio-margin",
               BorrowZeroOnBehalf),
    TargetSpec("lending-borrow-zero-onbehalf-guarded", "portfolio-margin",
               GuardedBorrowZeroOnBehalf, guarded=True),
    TargetSpec("staking-stake-zero-rewards", "reward", StakeZeroRewards),
    TargetSpec("staking-stake-zero-rewards-guarded", "reward",
               GuardedStakeZeroRewards, guarded=True),
    TargetSpec("vault-redeem-zero-receiver", "erc4626",
               RedeemZeroReceiver),
    TargetSpec("vault-redeem-zero-receiver-guarded", "erc4626",
               GuardedRedeemZeroReceiver, guarded=True),
    TargetSpec("governance-proposer-zero", "governance", ProposerZero),
    TargetSpec("governance-proposer-zero-guarded", "governance",
               GuardedProposerZero, guarded=True),
    TargetSpec("erc20-approve-zero", "silent-transfer", ApproveZero),
    TargetSpec("erc20-approve-zero-guarded", "silent-transfer",
               GuardedApproveZero, guarded=True),
    TargetSpec("staking-claim-zero-receiver", "reward", ClaimZeroReceiver),
    TargetSpec("staking-claim-zero-receiver-guarded", "reward",
               GuardedClaimZeroReceiver, guarded=True),
    TargetSpec("vault-deposit-zero-assets-fee", "erc4626",
               DepositZeroAssetsFee),
    TargetSpec("vault-deposit-zero-assets-fee-guarded", "erc4626",
               GuardedDepositZeroAssetsFee, guarded=True),
    TargetSpec("lending-borrow-zero-collateral", "portfolio-margin",
               BorrowZeroCollateral),
    TargetSpec("lending-borrow-zero-collateral-guarded", "portfolio-margin",
               GuardedBorrowZeroCollateral, guarded=True),
    TargetSpec("governance-vote-zero-weight", "governance", VoteZeroWeight),
    TargetSpec("governance-vote-zero-weight-guarded", "governance",
               GuardedVoteZeroWeight, guarded=True),
    TargetSpec("lending-liquidate-zero-seize", "portfolio-margin",
               LiquidateZeroSeize),
    TargetSpec("lending-liquidate-zero-seize-guarded", "portfolio-margin",
               GuardedLiquidateZeroSeize, guarded=True),
    TargetSpec("oracle-answer-negative", "oracle", OracleAnswerNegative),
    TargetSpec("oracle-answer-negative-guarded", "oracle",
               GuardedOracleAnswerNegative, guarded=True),
    TargetSpec("vault-withdraw-zero-owner", "erc4626", WithdrawZeroOwner),
    TargetSpec("vault-withdraw-zero-owner-guarded", "erc4626",
               GuardedWithdrawZeroOwner, guarded=True),
    TargetSpec("lending-supply-zero", "portfolio-margin", SupplyZero),
    TargetSpec("lending-supply-zero-guarded", "portfolio-margin",
               GuardedSupplyZero, guarded=True),
    TargetSpec("governance-execute-stale-eta", "governance",
               ExecuteStaleEta),
    TargetSpec("governance-execute-stale-eta-guarded", "governance",
               GuardedExecuteStaleEta, guarded=True),
    TargetSpec("staking-withdraw-zero-receiver", "reward",
               StakingWithdrawZeroReceiver),
    TargetSpec("staking-withdraw-zero-receiver-guarded", "reward",
               GuardedStakingWithdrawZeroReceiver, guarded=True),
    TargetSpec("lending-withdraw-zero", "portfolio-margin",
               WithdrawZeroPosition),
    TargetSpec("lending-withdraw-zero-guarded", "portfolio-margin",
               GuardedWithdrawZeroPosition, guarded=True),
    TargetSpec("staking-stake-zero-cooldown", "reward", StakeZeroCooldown),
    TargetSpec("staking-stake-zero-cooldown-guarded", "reward",
               GuardedStakeZeroCooldown, guarded=True),
    TargetSpec("oracle-future-timestamp", "oracle",
               OracleFutureTimestamp),
    TargetSpec("oracle-future-timestamp-guarded", "oracle",
               GuardedOracleFutureTimestamp, guarded=True),
]

# (vulnerable, guarded, hypothesis) -- what each pair is meant to demonstrate.
DIFFERENTIAL_PAIRS: list[tuple[str, str, str]] = [
    ("vulnerable", "safe",
     "ERC4626 share inflation: first-depositor donation steals a later deposit"),
    ("unchecked-underflow", "unchecked-underflow-guarded",
     "a transfer subtracts from a balance without a check, so a transfer larger than "
     "the balance wraps to a huge value and breaks conservation (unchecked arithmetic)"),
    ("unchecked-mul-overflow", "unchecked-mul-overflow-guarded",
     "a fee computed in an unchecked block overflows on a large amount, so the fee wraps "
     "to zero and the swap pays no fee"),
    ("wrapper", "wrapper-guarded",
     "wrapper-share / aToken accounting divergence under rebase and donation"),
    ("wrapper-stale-rate", "wrapper-stale-rate-guarded",
     "a wrapper mints shares at an exchange rate cached at deploy, so after the underlying "
     "appreciates a depositor is over-minted and the vault is insolvent at the true rate"),
    ("lending-oracle", "lending-oracle-guarded",
     "borrow against a manipulable spot-price oracle"),
    ("oracle-staleness", "oracle-staleness-guarded",
     "a borrow prices collateral off a feed with no freshness check, so after the "
     "real price crashes the stale feed still lends beyond the true collateral value"),
    ("oracle-twap-fallback", "oracle-twap-fallback-guarded",
     "a consumer falls back to the spot price when the TWAP is unavailable, so an attacker "
     "makes the TWAP unavailable and moves spot to borrow against a manipulated price"),
    ("oracle-zero-price", "oracle-zero-price-guarded",
     "a consumer accepts a zero oracle price, so a debt is cleared for free"),
    ("permit-replay", "permit-guarded",
     "replay of a signed authorization with no single-use binding"),
    ("allowance-reuse", "allowance-reuse-guarded",
     "a spend path checks the request against the total allowance instead of the "
     "remaining allowance, so one approval is spent repeatedly"),
    ("signature-malleability", "signature-malleability-guarded",
     "a permit deduplicates by raw signature bytes, so a malleated twin (r, n-s) of the "
     "same nonce spends the authorization a second time (ECDSA malleability)"),
    ("permit-deadline-bypass", "permit-deadline-bypass-guarded",
     "a permit accepts a signature past its deadline because the expiry is never checked, "
     "so an old signature is replayed after it should have expired"),
    ("signature-domain-collision", "signature-domain-collision-guarded",
     "a signature is deduplicated per function because the domain omits the selector, so one "
     "signature is replayed on a second function"),
    ("proxy-initializer", "proxy-guarded",
     "re-callable initializer hands the owner role to an attacker"),
    ("proxy-unguarded-upgrade", "proxy-unguarded-upgrade-guarded",
     "the proxy's upgrade entry point has no admin check, so an unprivileged caller "
     "points it at a malicious implementation and drains the vault"),
    ("arbitrary-call", "arbitrary-call-guarded",
     "a batch executor calls a caller-supplied target from its own address, so the attacker "
     "makes it call a token's transfer and drains the vault"),
    ("delegatecall-storage-overwrite", "delegatecall-storage-overwrite-guarded",
     "a contract delegatecalls to a caller-supplied target, which writes the owner slot "
     "in the contract's own storage and then drains it"),
    ("callback-reentrancy", "callback-guarded",
     "reentrant withdrawal drains the vault before state is updated"),
    ("readonly-reentrancy", "readonly-reentrancy-guarded",
     "a price view is read during a withdrawal callback before settlement, so it "
     "reports an inflated price and a consumer lends against it (read-only reentrancy)"),
    ("cross-function-reentrancy", "cross-function-reentrancy-guarded",
     "a withdrawal calls out before burning shares, so a callback re-enters a different "
     "function and moves the still-unburned shares before the payout lands"),
    ("native-receive-reentrancy", "native-receive-reentrancy-guarded",
     "a native-ETH withdrawal sends before zeroing the balance, so the attacker's receive() "
     "re-enters and withdraws again"),
    ("erc721-callback-reentrancy", "erc721-callback-reentrancy-guarded",
     "a redeem pays before burning the NFT, so safeTransferFrom's onERC721Received "
     "re-enters and pays again"),
    ("cross-contract-oracle", "cross-contract-oracle-guarded",
     "a market trusts an external oracle contract's report, so an attacker who "
     "controls that contract borrows far beyond their collateral's true value"),
    ("reporter-spoof", "reporter-spoof-guarded",
     "a consumer trusts a price report from whoever registered as the reporter, and "
     "registration is unguarded, so an attacker becomes the reporter and reports any price"),
    ("cross-protocol-strategy", "cross-protocol-strategy-guarded",
     "a vault prices redemptions off a strategy contract's self-reported assets, "
     "so an attacker who controls the strategy redeems more than it holds"),
    ("cross-protocol-unguarded-rate", "cross-protocol-unguarded-rate-guarded",
     "a consumer prices collateral off a second contract's rate that any caller can set, "
     "so the attacker inflates the rate and borrows against it"),
    ("access-control", "access-guarded",
     "ungated privileged setter lets a non-owner overwrite protected state"),
    ("tx-origin-auth", "tx-origin-auth-guarded",
     "a privileged function authorises on tx.origin, so a phishing contract the owner is "
     "tricked into calling passes the check and drains the owner"),
    ("ecrecover-zero-signer", "ecrecover-zero-signer-guarded",
     "a signature check compares ecrecover's result to an uninitialised owner, so an "
     "invalid signature that recovers to the zero address passes"),
    ("rounding-precision", "rounding-guarded",
     "deposit mints shares with a ceiling, so a dust deposit buys a whole share and "
     "redeems for far more (rounding-direction bug)"),
    ("rounding-fee-ceil", "rounding-fee-ceil-guarded",
     "a fee floors instead of ceiling, so a dust transfer pays zero and the protocol "
     "loses the rounding remainder"),
    ("math-iteration", "math-iteration-guarded",
     "a Newton square root stops after a fixed number of steps, so at the top of its "
     "domain it returns a value whose square exceeds the input (numerics-defined "
     "invariant: the solver never lands on its curve)"),
    ("math-rounding", "math-rounding-guarded",
     "a vault rounds up on both sides of a round trip, so a deposit and an immediate "
     "withdrawal returns one wei more than it brought (numerics-defined invariant: the "
     "integer implementation deviates from its own exact formula)"),
    ("timing-expiry", "timing-guarded",
     "an offer is accepted after its deadline because the clock is never checked "
     "(ordering/timing bug)"),
    ("timing-cliff", "timing-cliff-guarded",
     "a vesting claim checks the end of the schedule but not the cliff, so the beneficiary "
     "claims before the vesting start"),
    ("approve-race", "approve-race-guarded",
     "a spender front-runs an allowance reduction, spending the old allowance and then "
     "the reduced one, so total spend exceeds the largest approval"),
    ("info-disclosure", "info-guarded",
     "object read is gated on authentication, not ownership, so any caller reads "
     "another principal's record (IDOR / object-level authorization)"),
    ("hl-pm-supply", "hl-pm-supply-guarded",
     "portfolio-margin supplier withdraws lent-out funds, leaving debt unbacked"),
    ("hl-pm-liquidation", "hl-pm-liquidation-guarded",
     "liquidation uses the borrow LTV instead of 0.5 + 0.5*LTV, seizing healthy positions"),
    ("portfolio-margin-double-collateral", "portfolio-margin-double-collateral-guarded",
     "a deposit credits collateral without debiting the source, so the same tokens are "
     "counted twice and the account borrows more than it posted"),
    ("liquidation-overpay", "liquidation-overpay-guarded",
     "a liquidation seizes a bonus computed on the debt without capping it at the "
     "collateral actually held, so the protocol pays out more than the position is worth"),
    ("hl-outcome", "hl-outcome-guarded",
     "HIP-4 outcome merge refunds quote for unmatched Yes/No shares, minting value"),
    ("hl-question", "hl-question-guarded",
     "HIP-4 question merge pays n quote for a full No set instead of n-1, minting value"),
    ("outcome-losing-side-payout", "outcome-losing-side-payout-guarded",
     "a resolved market pays a position without checking it matches the winning outcome, "
     "so the losing side redeems"),
    ("cross-chain-replay", "cross-chain-guarded",
     "a cross-domain message is replayed, or executed on the wrong chain, because it "
     "carries no executed-marker and no destination binding"),
    ("cross-chain-signature-replay", "cross-chain-signature-replay-guarded",
     "a signature omits chainId from its domain, so the same signature is valid on a "
     "second chain and spends the authorization twice"),
    ("amm-slippage", "amm-guarded",
     "a swap output divides by the reserve instead of the reserve plus the input, so "
     "the pool invariant k = rx*ry decreases and the trader drains value"),
    ("amm-first-depositor-donation", "amm-first-depositor-donation-guarded",
     "the first LP mints one wei of shares and donates to the pool, so a later depositor's "
     "shares round to zero and the attacker withdraws the victim's deposit"),
    ("silent-transfer-failure", "silent-transfer-guarded",
     "a bridge credits a deposit even when the token transfer silently moved nothing "
     "(unchecked return / non-standard token)"),
    ("fee-on-transfer", "fee-on-transfer-guarded",
     "a deposit credits the requested amount while a fee-on-transfer token delivers "
     "less, so the ledger over-states the vault's holdings (fee-on-transfer accounting)"),
    ("flashloan-governance", "flashloan-governance-guarded",
     "governance counts a voter's current balance instead of a proposal snapshot, so a "
     "flash loan passes a proposal the attacker never held power for"),
    ("governance-double-execution", "governance-double-execution-guarded",
     "a passed proposal has no executed flag, so it is executed repeatedly and pays its "
     "grant each time"),
    ("griefing-dos", "griefing-guarded",
     "one frozen position blocks the entire liquidation path, so an attacker griefs the "
     "protocol into permanent bad debt"),
    ("unbounded-loop-dos", "unbounded-loop-dos-guarded",
     "a payout loops over every member in one transaction, so an attacker joins until "
     "the loop exceeds the gas budget and distribution reverts for everyone"),
    ("reward-manipulation", "reward-guarded",
     "a stake fails to checkpoint the staker's reward debt, so an attacker stakes after a "
     "distribution and claims rewards they never accrued"),
    ("reward-double-claim", "reward-double-claim-guarded",
     "a claim pays the accrued reward but never zeroes it, so a second claim pays it again"),
    ("storage-collision", "storage-guarded",
     "unprivileged implementation logic can write the proxy's reserved admin slot and "
     "take ownership"),
    ("facet-storage-collision", "facet-storage-collision-guarded",
     "two facets declare variables at the same storage slot, so writing the setting "
     "corrupts the vault balance and the vault pays out the corrupted value"),
    ("decimals-mismatch", "decimals-guarded",
     "the vault assumes every token has 6 decimals, so an 18-decimal deposit is credited "
     "1e12x its real value"),
    ("oracle-decimals-mismatch", "oracle-decimals-mismatch-guarded",
     "a price feed's exponent is not the decimals the consumer assumes, so the price is off "
     "by orders of magnitude and an attacker borrows far beyond the collateral's value"),
    ("sandwich-slippage", "sandwich-guarded",
     "a front-run / victim-swap / back-run sandwich extracts the victim's price impact "
     "because the victim's slippage limit is not enforced (ordering / MEV)"),
    ("mcp-cors", "mcp-cors-guarded",
     "an MCP protected resource reflects any Origin (including 'null') while allowing "
     "credentials, so an attacker page reads the user's authenticated cross-origin response"),
    ("mcp-audience", "mcp-audience-guarded",
     "an MCP token verifier checks signature and expiry but not audience or tenant, so a "
     "token minted for one resource or site is accepted by another (cross-tenant read)"),
    ("mcp-consent", "mcp-consent-guarded",
     "an OAuth authorization code is exchanged by a client the user did not consent to, "
     "so the attacker receives the victim's token"),
    ("mcp-tenant", "mcp-tenant-guarded",
     "a tenant-scoped tool trusts the requested tenant parameter instead of the token's "
     "tenant claim, so a site-a token reads site-b data"),
    ("mcp-scope", "mcp-scope-guarded",
     "a tool honours the OAuth scope but not the source-of-truth permission behind it, "
     "so a read scope reaches a project the user cannot read"),
    ("cross-chain-deposit", "cross-chain-deposit-guarded",
     "a deposit is credited on the happy path and refunded again through a second "
     "recognition path, so one deposit is paid twice (settlement double-payment)"),
    ("egress-retry", "egress-retry-guarded",
     "an egress id is paid again when its broadcast is retried, so one withdrawal is "
     "paid twice (egress retry double-settlement)"),
    ("settlement-refund-replay", "settlement-refund-replay-guarded",
     "a refund credits the escrow with no idempotency check, so it is paid twice"),
    ("threshold-signing", "threshold-signing-guarded",
     "a vault executes on a caller-claimed quorum instead of distinct key shares, so a "
     "single share (or one repeated share) authorises a transaction (threshold bypass)"),
    ("threshold-non-owner", "threshold-non-owner-guarded",
     "a multisig counts a signature from a non-owner, so a non-owner completes the quorum"),
    ("weak-randomness", "weak-randomness-guarded",
     "a lottery derives its outcome from a block value the attacker can bias, so the "
     "attacker grinds until it wins"),
    ("oracle-incomplete-round", "oracle-incomplete-round-guarded",
     "a consumer uses an answer whose answeredInRound is behind roundId, so it borrows "
     "against a price that has not settled for the current round"),
    ("permit-zero-deadline", "permit-zero-deadline-guarded",
     "a permit treats deadline == 0 as never expiring, so a signature with no real "
     "deadline authorises"),
    ("selfdestruct-forced-balance", "selfdestruct-forced-balance-guarded",
     "a vault uses its raw ETH balance as total assets, so a selfdestruct send inflates "
     "the share price and the attacker extracts more than its share of the real deposits"),
    ("erc1155-batch-reentrancy", "erc1155-batch-reentrancy-guarded",
     "a batch redeem pays the full balance per item but debits the shared balance once, "
     "so a batch of N items pays N times"),
    ("governance-no-timelock", "governance-no-timelock-guarded",
     "a queued proposal executes with no delay because eta is set to now instead of "
     "now + delay"),
    ("proxy-selfdestruct", "proxy-selfdestruct-guarded",
     "a proxy delegatecalls to an implementation that can selfdestruct, which destroys "
     "the proxy's code and strands its balance"),
    ("erc4626-max-deposit-bypass", "erc4626-max-deposit-bypass-guarded",
     "a vault's deposit never checks maxDeposit, so the vault exceeds its own cap"),
    ("timing-tolerance", "timing-tolerance-guarded",
     "an entry window accepts a 15-second tolerance, so a miner shifts the block "
     "timestamp and enters after the close"),
    ("erc4626-preview-mismatch", "erc4626-preview-mismatch-guarded",
     "a vault's redeem pays less than previewRedeem, so an integrator that lends "
     "against the preview is short"),
    ("info-getter-leak", "info-getter-leak-guarded",
     "a view returns the contract's secret to any caller, with no owner check"),
    ("oracle-round-zero", "oracle-round-zero-guarded",
     "a consumer accepts an uninitialised feed (roundId == 0) and borrows against it"),
    ("erc20-zero-burn", "erc20-zero-burn-guarded",
     "a transfer to address(0) succeeds and burns the supply"),
    ("self-liquidation", "self-liquidation-guarded",
     "a borrower liquidates its own healthy position for a bonus"),
    ("access-control-renounce", "access-control-renounce-guarded",
     "an unguarded renounceOwnership sets the owner to address(0), leaving the "
     "contract ownerless"),
    ("delegatecall-loop-reentrancy", "delegatecall-loop-reentrancy-guarded",
     "a loop delegatecalls each target and one target re-enters the loop, so it "
     "pays one extra time"),
    ("staking-unstake-without-stake", "staking-unstake-without-stake-guarded",
     "unstake never checks a prior stake, so an attacker drains the pool with no stake"),
    ("escrow-release-wrong-party", "escrow-release-wrong-party-guarded",
     "release pays msg.sender instead of the beneficiary, so the caller takes the escrow"),
    ("vault-zero-deposit", "vault-zero-deposit-guarded",
     "a deposit of assets == 0 mints a share"),
    ("auction-zero-bid", "auction-zero-bid-guarded",
     "a zero bid wins the auction"),
    ("oracle-derived-decimals", "oracle-derived-decimals-guarded",
     "a derived price divides two feeds of different decimals without normalising, "
     "so the price is off by a power of ten"),
    ("lending-repay-onbehalfof", "lending-repay-onbehalfof-guarded",
     "repay debits the onBehalfOf account instead of the payer, so an attacker "
     "clears its debt with a victim's funds"),
    ("vault-withdraw-zero-shares", "vault-withdraw-zero-shares-guarded",
     "a withdrawal of shares == 0 still pays out"),
    ("governance-eta-zero", "governance-eta-zero-guarded",
     "a proposal with an unset eta executes immediately"),
    ("vault-deposit-zero-receiver", "vault-deposit-zero-receiver-guarded",
     "a deposit to address(0) mints shares that can never be redeemed"),
    ("erc20-self-transfer", "erc20-self-transfer-guarded",
     "a transferFrom with from == to mints a balance"),
    ("lending-borrow-zero", "lending-borrow-zero-guarded",
     "a borrow of amount == 0 still pays out"),
    ("vault-redeem-zero-assets", "vault-redeem-zero-assets-guarded",
     "a redeem of assets == 0 burns shares for nothing"),
    ("lending-repay-zero", "lending-repay-zero-guarded",
     "a repay of amount == 0 clears the debt"),
    ("oracle-heartbeat-zero", "oracle-heartbeat-zero-guarded",
     "a feed with no heartbeat is never stale, so a borrow is priced on a dead feed"),
    ("erc20-transfer-self-contract", "erc20-transfer-self-contract-guarded",
     "a transfer to address(this) parks the tokens in the contract"),
    ("staking-claim-zero-stake", "staking-claim-zero-stake-guarded",
     "a claim with no stake pays out"),
    ("governance-voting-period-zero", "governance-voting-period-zero-guarded",
     "a proposal with a zero voting period executes immediately"),
    ("vault-deposit-arbitrary-receiver", "vault-deposit-arbitrary-receiver-guarded",
     "a deposit that spends a third party's assets"),
    ("lending-liquidate-zero-debt", "lending-liquidate-zero-debt-guarded",
     "a zero-debt liquidation seizes collateral"),
    ("oracle-round-regression", "oracle-round-regression-guarded",
     "a consumer accepts an older round"),
    ("vault-withdraw-zero-receiver", "vault-withdraw-zero-receiver-guarded",
     "a withdraw to address(0) burns shares"),
    ("governance-quorum-zero", "governance-quorum-zero-guarded",
     "a proposal with a zero quorum passes with no votes"),
    ("erc20-approve-self-contract", "erc20-approve-self-contract-guarded",
     "an approve to address(this) grants the contract an allowance over itself"),
    ("lending-repay-zero-onbehalf", "lending-repay-zero-onbehalf-guarded",
     "a repay with onBehalfOf == address(0) burns the credit"),
    ("governance-executor-zero", "governance-executor-zero-guarded",
     "a proposal with executor == address(0) still executes"),
    ("oracle-decimals-zero", "oracle-decimals-zero-guarded",
     "a feed with decimals == 0 prices a borrow"),
    ("erc20-transfer-from-zero", "erc20-transfer-from-zero-guarded",
     "a transferFrom from address(0) mints"),
    ("staking-unstake-zero", "staking-unstake-zero-guarded",
     "a zero-amount unstake pays out"),
    ("vault-deposit-self-receiver", "vault-deposit-self-receiver-guarded",
     "a deposit to address(this) parks shares in the vault"),
    ("lending-borrow-zero-onbehalf", "lending-borrow-zero-onbehalf-guarded",
     "a borrow with onBehalfOf == address(0) mints debt to nobody"),
    ("staking-stake-zero-rewards", "staking-stake-zero-rewards-guarded",
     "a zero-amount stake accrues rewards"),
    ("vault-redeem-zero-receiver", "vault-redeem-zero-receiver-guarded",
     "a redeem to address(0) burns shares"),
    ("governance-proposer-zero", "governance-proposer-zero-guarded",
     "a proposal with proposer == address(0) is created by nobody"),
    ("erc20-approve-zero", "erc20-approve-zero-guarded",
     "an approve to address(0) burns the allowance"),
    ("staking-claim-zero-receiver", "staking-claim-zero-receiver-guarded",
     "a claim to address(0) burns the reward"),
    ("vault-deposit-zero-assets-fee", "vault-deposit-zero-assets-fee-guarded",
     "a zero-asset deposit charges a fee"),
    ("lending-borrow-zero-collateral", "lending-borrow-zero-collateral-guarded",
     "a borrow with no collateral issues debt"),
    ("governance-vote-zero-weight", "governance-vote-zero-weight-guarded",
     "a zero-weight vote counts"),
    ("lending-liquidate-zero-seize", "lending-liquidate-zero-seize-guarded",
     "a liquidation reduces debt without seizing collateral"),
    ("oracle-answer-negative", "oracle-answer-negative-guarded",
     "a complete round stores a negative answer"),
    ("vault-withdraw-zero-owner", "vault-withdraw-zero-owner-guarded",
     "a withdraw burns shares for address(0)"),
    ("lending-supply-zero", "lending-supply-zero-guarded",
     "a supply of zero assets mints shares"),
    ("governance-execute-stale-eta", "governance-execute-stale-eta-guarded",
     "an execute with a stale ETA succeeds"),
    ("staking-withdraw-zero-receiver", "staking-withdraw-zero-receiver-guarded",
     "a staking withdraw to address(0) burns the stake"),
    ("lending-withdraw-zero", "lending-withdraw-zero-guarded",
     "a zero-amount withdraw closes the position"),
    ("staking-stake-zero-cooldown", "staking-stake-zero-cooldown-guarded",
     "a zero-amount stake starts the cooldown"),
    ("oracle-future-timestamp", "oracle-future-timestamp-guarded",
     "an answer is dated in the future"),
]

# Two recent incidents, modelled as executable classes: a claim credited at a
# stored rate after the live one moved (hyUSD / Hylo), and a native-yield mint
# no asset backs that is bridged out before reconcile (ApeChain).
TARGET_SPECS.extend([
    TargetSpec("stake-rate-gap", "stake-rate-gap", StakeRateGap),
    TargetSpec("stake-rate-gap-guarded", "stake-rate-gap", GuardedStakeRateGap,
               guarded=True),
    TargetSpec("native-yield-mint", "native-yield-mint", NativeYieldMint),
    TargetSpec("native-yield-mint-guarded", "native-yield-mint",
               GuardedNativeYieldMint, guarded=True),
    TargetSpec("bridge-remote-credit", "bridge-remote-credit",
               BridgeRemoteCredit),
    TargetSpec("bridge-remote-credit-guarded", "bridge-remote-credit",
               GuardedBridgeRemoteCredit, guarded=True),
])

# The financial-model class: a correct implementation of an inconsistent model.
# ``valuation-inconsistency`` pays for an asset at one rate and books it at
# another (Hylo); ``mechanism-feedback`` liquidates into the pool that prices the
# collateral (Omnipair). Both need no code defect at all.
TARGET_SPECS.extend([
    TargetSpec("valuation-inconsistency", "valuation-inconsistency",
               ValuationInconsistency),
    TargetSpec("valuation-inconsistency-guarded", "valuation-inconsistency",
               GuardedValuationInconsistency, guarded=True),
    TargetSpec("mechanism-feedback", "mechanism-feedback", MechanismFeedback),
    TargetSpec("mechanism-feedback-guarded", "mechanism-feedback",
               GuardedMechanismFeedback, guarded=True),
])

DIFFERENTIAL_PAIRS.extend([
    ("ledger-desync", "ledger-desync-guarded",
     "a failed deposit is rolled back on the sub-account but not on the pool, a "
     "rejected aggregate update is swallowed instead of reverting, and repeated "
     "withdrawals collapse the recorded total while the uncapped utilisation rate "
     "explodes, so the inflated claim is accepted as collateral (EVAA Main Pool, "
     "December 2026)"),
    ("credit-loop", "credit-loop-guarded",
     "the deposit-recognition path credits an inbound event the protocol itself "
     "emits, so the protocol's own payout manufactures the deposit that justifies "
     "the next payout and its balance is drained without any money moving -- the "
     "same transfer re-credited, or a credit attributed to an account that never "
     "funded it, reach the same loop (Relay, January 2027)"),
    ("valuation-inconsistency", "valuation-inconsistency-guarded",
     "the pool credits a claim at the valuation it books the asset and pays it out "
     "at a different one, so a round trip returns more of the asset than it brought "
     "and the existing holders' claim is diluted (the Hylo shape: no stale price, no "
     "market move, no code defect)"),
    ("mechanism-feedback", "mechanism-feedback-guarded",
     "the liquidation values the collateral and executes the sale into the pool whose "
     "reserves price it, so the mechanism moves the price it settles at and liquidates "
     "a position the external price never made unsafe (the Omnipair shape)"),
])

DIFFERENTIAL_PAIRS.extend([
    ("stake-rate-gap", "stake-rate-gap-guarded",
     "a share claim credited at the rate the protocol last stored, while the live "
     "rate a flash loan can move has already diverged: the depositor buys the claim "
     "at the stale price and the existing holders absorb the difference"),
    ("native-yield-mint", "native-yield-mint-guarded",
     "a native-yield module mints supply no reserve asset backs, then the bridge "
     "credits the destination for it, so tokens that never existed leave the chain"),
    ("bridge-remote-credit", "bridge-remote-credit-guarded",
     "the source mints unbacked supply, the bridge moves real reserve out with the "
     "unbacked burn, and the destination pays its own reserve for the credit, so the "
     "source's honest holders are left short (the ApeChain shape, with the far side "
     "modelled)"),
])

# Historical exploit styles: account-abstraction replay, delegated-EOA drains, a
# transient-storage guard cleared early, an L2 price read with no uptime check,
# concentrated-liquidity price manipulation, and a bridge verifier that credits
# an unproved message. Registered from one table so the model, its control and
# the catalogue entry cannot drift apart.
from .exploit_styles import EXPLOIT_STYLES  # noqa: E402 -- after TargetSpec

TARGET_SPECS.extend(
    spec
    for kind, _pair, vulnerable, guarded in EXPLOIT_STYLES
    for spec in (
        TargetSpec(kind, kind, vulnerable),
        TargetSpec(f"{kind}-guarded", kind, guarded, guarded=True),
    )
)
DIFFERENTIAL_PAIRS.extend(
    (kind, f"{kind}-guarded", cls.__doc__.strip().splitlines()[0]
     if cls.__doc__ else kind)
    for kind, _pair, cls, _guarded in EXPLOIT_STYLES
)

# Post-quantum signature misuse: the flaws that survive a correct primitive.
TARGET_SPECS.extend(
    TargetSpec(name, "permit", cls, guarded=name.endswith("-guarded"))
    for name, cls in PQ_TARGETS
)

# Post-quantum *migration* code: rotation replay, a legacy-key claim with no
# proof of possession, and a verifier that ignores its domain and algorithm.
TARGET_SPECS.extend(
    TargetSpec(name, kind, cls, guarded=name.endswith("-guarded"))
    for name, kind, cls in PQ_MIGRATION_TARGETS
)

# Balance-vs-liability drain: a withdraw()/sweep() entry point that pays out the
# whole balance while a distinct party's accrued fees are still owed, so the
# treasury can never sweep what it was promised. The unprivileged caller is the
# shape modelled here.
TARGET_SPECS.extend([
    TargetSpec("liability-drain", "liability-drain", TreasuryVault),
    TargetSpec("liability-drain-guarded", "liability-drain", GuardedTreasuryVault,
               guarded=True),
])

# Bridge fill replay: a spoke pays a relay without recording that it was filled, so
# the same relay is paid twice and the second payout is backed by no deposit of
# its own, leaving other users' relays unpayable.
TARGET_SPECS.extend([
    TargetSpec("bridge-fill-replay", "bridge-fill-replay", BridgeSpoke),
    TargetSpec("bridge-fill-replay-guarded", "bridge-fill-replay", GuardedBridgeSpoke,
               guarded=True),
])

# Caller-chosen memory offset: a router writes at base+offset with only a lower
# bound, so a wrapping offset rewrites the free memory pointer and the next
# allocation overwrites the call it already whitelisted.
TARGET_SPECS.extend([
    TargetSpec("memory-offset-overwrite", "memory-offset-overwrite", ButterRouter),
    TargetSpec("memory-offset-overwrite-guarded", "memory-offset-overwrite",
               GuardedButterRouter, guarded=True),
])

# Multicall msg.value reuse: every delegatecall sub-call sees the full msg.value,
# so one payment is credited once per entry.
TARGET_SPECS.extend([
    TargetSpec("multicall-msgvalue-reuse", "multicall-msgvalue-reuse",
               MulticallRouter),
    TargetSpec("multicall-msgvalue-reuse-guarded", "multicall-msgvalue-reuse",
               GuardedMulticallRouter, guarded=True),
])

# Permit front-run: a public permit nonce is consumed by a front-runner, so the
# victim's permit-and-act transaction reverts and the action never happens.
TARGET_SPECS.extend([
    TargetSpec("permit-griefing", "permit-griefing", PermitFlow),
    TargetSpec("permit-griefing-guarded", "permit-griefing", GuardedPermitFlow,
               guarded=True),
])

# Gas griefing: a call that forwards all its gas leaves the caller 1/64 and no
# room to run its own cleanup (EIP-150).
TARGET_SPECS.extend([
    TargetSpec("gas-griefing-63-64", "gas-griefing-63-64", GasGriefing),
    TargetSpec("gas-griefing-63-64-guarded", "gas-griefing-63-64",
               GuardedGasGriefing, guarded=True),
])

# Rate-limit bypass: a per-transaction cap with no cumulative window cap.
TARGET_SPECS.extend([
    TargetSpec("rate-limit-bypass", "rate-limit-bypass", RateLimitBypass),
    TargetSpec("rate-limit-bypass-guarded", "rate-limit-bypass",
               GuardedRateLimitBypass, guarded=True),
])

# Selector clash: a proxy function shadows an implementation function.
TARGET_SPECS.extend([
    TargetSpec("selector-clash", "selector-clash", SelectorClash),
    TargetSpec("selector-clash-guarded", "selector-clash", GuardedSelectorClash,
               guarded=True),
])
# Unvalidated parameter: a risk parameter accepted with no bound, consumed by an
# operation that assumes it, so an ordinary borrower opens a position the
# collateral cannot repay. The largest shape in the live incident corpus
# (`Missing Input Validation` / `Risk Parameter Abuse`).
TARGET_SPECS.extend([
    TargetSpec("param-unvalidated", "param-unvalidated", CollateralMarket),
    TargetSpec("param-unvalidated-guarded", "param-unvalidated", GuardedCollateralMarket,
               guarded=True),
])
DIFFERENTIAL_PAIRS.extend([
    ("param-unvalidated", "param-unvalidated-guarded",
     "the collateral factor is accepted with no ceiling, so a borrower takes a loan "
     "above 100 % of the collateral and the market is left with debt it cannot cover"),
])

DIFFERENTIAL_PAIRS.extend([
    ("liability-drain", "liability-drain-guarded",
     "the withdraw() entry point pays out the whole balance, including fees owed to a "
     "distinct treasury, so the treasury's sweep can no longer pay (balance < owed)"),
    ("bridge-fill-replay", "bridge-fill-replay-guarded",
     "a bridge spoke pays a relay's recorded amount without marking the relay "
     "filled, so the same relay is filled again and the second payout is backed "
     "by no deposit of its own, draining the reserve other users' relays rely on"),
    ("memory-offset-overwrite", "memory-offset-overwrite-guarded",
     "a router writes a swap amount at base+offset where the offset is caller "
     "chosen and only lower-bounded, so a wrapping offset rewrites the free "
     "memory pointer and the next allocation overwrites the already-whitelisted "
     "call, making the router execute transferFrom on real tokens"),
    ("multicall-msgvalue-reuse", "multicall-msgvalue-reuse-guarded",
     "a router delegatecalls each entry of a multicall in the caller's context, "
     "so every sub-call sees the full msg.value and one payment is credited "
     "once per entry"),
    ("permit-griefing", "permit-griefing-guarded",
     "a single permit-and-act transaction reverts when a front-runner submits "
     "the public permit first and consumes its nonce, so the victim's action "
     "never happens"),
    ("gas-griefing-63-64", "gas-griefing-63-64-guarded",
     "a contract forwards all its remaining gas to an untrusted callee and "
     "still has cleanup to run, so EIP-150 leaves it 1/64 and the cleanup "
     "cannot run"),
    ("rate-limit-bypass", "rate-limit-bypass-guarded",
     "a bridge enforces a per-transaction cap but no cumulative window cap, "
     "so one large transfer is split into several that each pass"),
    ("selector-clash", "selector-clash-guarded",
     "a proxy function shares a selector with an implementation function, so "
     "the implementation function is shadowed and unreachable"),
])

# Two 2026 exploit shapes: collateral credited without the asset arriving (Drift,
# "fabricated collateral") and a reward paid on gross volume with no cost (Drift,
# "artificial trading"). Registered from one import so the model, its control and
# the catalogue entry cannot drift apart.
from .incident_2026_targets import (  # noqa: E402 -- after TargetSpec
    FabricatedCollateral,
    GuardedFabricatedCollateral,
    GuardedWashTradeReward,
    WashTradeReward,
)

TARGET_SPECS.extend([
    TargetSpec("fabricated-collateral", "fabricated-collateral",
               FabricatedCollateral),
    TargetSpec("fabricated-collateral-guarded", "fabricated-collateral",
               GuardedFabricatedCollateral, guarded=True),
    TargetSpec("wash-trade-reward", "wash-trade-reward", WashTradeReward),
    TargetSpec("wash-trade-reward-guarded", "wash-trade-reward",
               GuardedWashTradeReward, guarded=True),
])
DIFFERENTIAL_PAIRS.extend([
    ("fabricated-collateral", "fabricated-collateral-guarded",
     "a deposit credits collateral without the asset arriving, so the account "
     "borrows real cash against collateral that does not exist and the market "
     "lends more than it holds (the Drift fabricated-collateral shape)"),
    ("wash-trade-reward", "wash-trade-reward-guarded",
     "a reward is paid on gross trading volume with no cost, so a wash trade "
     "farms a reward that no real economic activity backs (the Drift "
     "artificial-trading shape)"),
])

# Three invariant *families* the registry did not carry: a monotonic counter that
# a reset lowers (replay), a consumed nonce that is paid more than once
# (uniqueness), and a permanent unguarded pause that strands every claim
# (reachability). Each is a vulnerable/guarded pair differing in one method.
from .family_targets import (  # noqa: E402 -- after TargetSpec
    FreezeVault,
    GuardedFreezeVault,
    GuardedMonotonicCounter,
    GuardedUniqueNonce,
    MonotonicCounter,
    UniqueNonce,
)

TARGET_SPECS.extend([
    TargetSpec("monotonic-counter-reset", "permit", MonotonicCounter),
    TargetSpec("monotonic-counter-reset-guarded", "permit",
               GuardedMonotonicCounter, guarded=True),
    TargetSpec("unique-nonce-replay", "permit", UniqueNonce),
    TargetSpec("unique-nonce-replay-guarded", "permit", GuardedUniqueNonce,
               guarded=True),
    TargetSpec("reachability-freeze", "griefing", FreezeVault),
    TargetSpec("reachability-freeze-guarded", "griefing", GuardedFreezeVault,
               guarded=True),
])
DIFFERENTIAL_PAIRS.extend([
    ("monotonic-counter-reset", "monotonic-counter-reset-guarded",
     "an epoch rotation resets a monotone counter to zero, so a value consumed in "
     "an earlier epoch is accepted again (the nonce/epoch reset shape)"),
    ("unique-nonce-replay", "unique-nonce-replay-guarded",
     "a redeem accepts any nonce at or below the current one every time it is "
     "called, so the same signed nonce pays out repeatedly (the nullifier-reuse "
     "shape)"),
    ("reachability-freeze", "reachability-freeze-guarded",
     "any caller can permanently close the withdraw path while users hold a "
     "positive claim, so their funds are stranded (the freeze/DoS shape)"),
])

# Privacy primitives: the state around a ZK verifier, an FHE handle or a
# commit-reveal pair. The primitive itself is not modelled; the contract logic
# that consumes it is, which is where the payout lives.
from .privacy_targets import (  # noqa: E402 -- after TargetSpec
    CommitRevealBypass,
    FheAclBypass,
    FheCiphertextIntegrity,
    FheUninitialized,
    GuardedCommitRevealBypass,
    GuardedFheAclBypass,
    GuardedFheCiphertextIntegrity,
    GuardedFheUninitialized,
    GuardedZKNullifierReuse,
    GuardedZKProofUnbound,
    ZKNullifierReuse,
    ZKProofUnbound,
)

TARGET_SPECS.extend([
    TargetSpec("zk-nullifier-reuse", "zk", ZKNullifierReuse),
    TargetSpec("zk-nullifier-reuse-guarded", "zk", GuardedZKNullifierReuse,
               guarded=True),
    TargetSpec("zk-proof-unbound", "zk", ZKProofUnbound),
    TargetSpec("zk-proof-unbound-guarded", "zk", GuardedZKProofUnbound, guarded=True),
    TargetSpec("fhe-acl-bypass", "fhe", FheAclBypass),
    TargetSpec("fhe-acl-bypass-guarded", "fhe", GuardedFheAclBypass, guarded=True),
    TargetSpec("fhe-uninitialized-ciphertext", "fhe", FheUninitialized),
    TargetSpec("fhe-uninitialized-ciphertext-guarded", "fhe",
               GuardedFheUninitialized, guarded=True),
    TargetSpec("fhe-ciphertext-integrity", "fhe", FheCiphertextIntegrity),
    TargetSpec("fhe-ciphertext-integrity-guarded", "fhe",
               GuardedFheCiphertextIntegrity, guarded=True),
    TargetSpec("commit-reveal-mismatch", "commit-reveal", CommitRevealBypass),
    TargetSpec("commit-reveal-mismatch-guarded", "commit-reveal",
               GuardedCommitRevealBypass, guarded=True),
])
DIFFERENTIAL_PAIRS.extend([
    ("zk-nullifier-reuse", "zk-nullifier-reuse-guarded",
     "a proof is accepted every time for the same nullifier, so the credit is "
     "minted repeatedly (the double-spend-proof shape)"),
    ("zk-proof-unbound", "zk-proof-unbound-guarded",
     "a withdrawal accepts a proof for an earlier state root, so a proof computed "
     "for one state authorises a withdrawal from another (the wrong-state-proof "
     "shape)"),
    ("fhe-acl-bypass", "fhe-acl-bypass-guarded",
     "a decrypt returns the value to any caller, so an address with no ACL grant "
     "learns a ciphertext it was never authorised to read"),
    ("fhe-uninitialized-ciphertext", "fhe-uninitialized-ciphertext-guarded",
     "a read of a handle that was never encrypted returns an uninitialised value "
     "the contract then trusts"),
    ("fhe-ciphertext-integrity", "fhe-ciphertext-integrity-guarded",
     "a decrypt trusts the caller's claimed value instead of the committed "
     "ciphertext, so a tampered ciphertext changes the result"),
    ("commit-reveal-mismatch", "commit-reveal-mismatch-guarded",
     "a reveal is accepted without hashing to the stored commit, so a front-runner "
     "reveals a different secret than the one committed"),
])

# Four DeFi / cross-chain classes the registry did not hold: an unwrap that does
# not burn the wrapped asset, a claim with no per-address record, a spend that
# ignores a session cap, and a withdrawal released before its proof finalises.
from .defi_extra_targets import (  # noqa: E402 -- after TargetSpec
    GuardedL2Withdraw,
    GuardedMerkleClaim,
    GuardedSpendingLimit,
    GuardedWrappedNativeBacking,
    L2WithdrawBeforeFinality,
    MerkleClaim,
    SpendingLimitBypass,
    WrappedNativeBacking,
)

TARGET_SPECS.extend([
    TargetSpec("wrapped-native-backing", "wrap", WrappedNativeBacking),
    TargetSpec("wrapped-native-backing-guarded", "wrap",
               GuardedWrappedNativeBacking, guarded=True),
    TargetSpec("merkle-claim", "merkle", MerkleClaim),
    TargetSpec("merkle-claim-guarded", "merkle", GuardedMerkleClaim, guarded=True),
    TargetSpec("spending-limit", "session-key", SpendingLimitBypass),
    TargetSpec("spending-limit-guarded", "session-key", GuardedSpendingLimit,
               guarded=True),
    TargetSpec("l2-withdraw-before-finality", "l2", L2WithdrawBeforeFinality),
    TargetSpec("l2-withdraw-before-finality-guarded", "l2", GuardedL2Withdraw,
               guarded=True),
])
DIFFERENTIAL_PAIRS.extend([
    ("wrapped-native-backing", "wrapped-native-backing-guarded",
     "an unwrap pays the native asset without burning the wrapped one, so the "
     "wrapped supply exceeds the native that backs it (the wrapping-confusion shape)"),
    ("merkle-claim", "merkle-claim-guarded",
     "a claim never records the claimant, so one address claims its leaf "
     "repeatedly (the airdrop-proof-bypass shape)"),
    ("spending-limit", "spending-limit-guarded",
     "a session key spends without enforcing its cap, so the cap is exceeded "
     "(the spending-limit-bypass shape)"),
    ("l2-withdraw-before-finality", "l2-withdraw-before-finality-guarded",
     "a withdrawal is released with no finalised proof, so value leaves before "
     "the proof that backs it (the L2-finality-bypass shape)"),
])

# Two high-payout classes with deterministic models: a narrowing cast in a limit
# check (uint128(amount) guarded, amount paid) and an LST redeemed at a cached
# exchange rate after a loss.
from .cast_rate_targets import (  # noqa: E402 -- after TargetSpec
    GuardedStaleRateRedeem,
    GuardedTruncatedLimit,
    StaleRateRedeem,
    TruncatedLimitBypass,
)

TARGET_SPECS.extend([
    TargetSpec("cast-truncated-limit", "cast", TruncatedLimitBypass),
    TargetSpec("cast-truncated-limit-guarded", "cast", GuardedTruncatedLimit,
               guarded=True),
    TargetSpec("lst-stale-exchange-rate", "lst", StaleRateRedeem),
    TargetSpec("lst-stale-exchange-rate-guarded", "lst", GuardedStaleRateRedeem,
               guarded=True),
])
DIFFERENTIAL_PAIRS.extend([
    ("cast-truncated-limit", "cast-truncated-limit-guarded",
     "a withdraw compares a projection of the amount against a limit but pays the "
     "full amount, so a wrapped value passes the limit and drains the vault (the "
     "narrowing-cast shape)"),
    ("lst-stale-exchange-rate", "lst-stale-exchange-rate-guarded",
     "a redemption is paid at the staker's entry price, so after a loss report the "
     "first to leave is paid more than the backing holds and the remaining holders "
     "absorb the shortfall (the unsocialised-slashing shape)"),
])

# Uniswap v4 and AI-oracle classes: a lock released while a delta is unsettled, a
# singleton keyed by currency so one pool debits another, and a consumer that
# adopts any answer from an off-chain model with no sanity band.
from .v4_ai_targets import (  # noqa: E402 -- after TargetSpec
    AiOracleUnbounded,
    GuardedAiOracle,
    GuardedV4Pool,
    GuardedV4Unlock,
    V4PoolConfusion,
    V4UnlockImbalance,
)

TARGET_SPECS.extend([
    TargetSpec("v4-unlock-imbalance", "v4-lock", V4UnlockImbalance),
    TargetSpec("v4-unlock-imbalance-guarded", "v4-lock", GuardedV4Unlock,
               guarded=True),
    TargetSpec("v4-pool-confusion", "v4-pool", V4PoolConfusion),
    TargetSpec("v4-pool-confusion-guarded", "v4-pool", GuardedV4Pool, guarded=True),
    TargetSpec("ai-oracle-unbounded", "ai-oracle", AiOracleUnbounded),
    TargetSpec("ai-oracle-unbounded-guarded", "ai-oracle", GuardedAiOracle,
               guarded=True),
])
DIFFERENTIAL_PAIRS.extend([
    ("v4-unlock-imbalance", "v4-unlock-imbalance-guarded",
     "the singleton releases its lock while a caller still owes a delta, so the "
     "caller keeps tokens it never settled (the v4 lock/unlock bypass)"),
    ("v4-pool-confusion", "v4-pool-confusion-guarded",
     "pool state is keyed by the currency instead of the pool id, so a swap in one "
     "pool debits another pool's backing (the v4 singleton state-confusion shape)"),
    ("ai-oracle-unbounded", "ai-oracle-unbounded-guarded",
     "a consumer adopts any answer an off-chain model returns, so a fabricated "
     "price outside the sanity band is used as a real one (the AI-oracle shape)"),
])

# Seven money classes with deterministic models: a burn that never debits, a
# harvest credited on the strategy's own report, a LIFO withdrawal queue, a
# session key that never expires and one that never consumes its nonce, an
# operator that exits before a reported slash, and a bridge message credited on
# the wrong chain.
from .defi_more_targets import (  # noqa: E402 -- after TargetSpec
    ChainAccountConfusion,
    GuardedChainAccountConfusion,
    GuardedHarvestUnbacked,
    GuardedLstQueueBypass,
    GuardedRestakingSlashBypass,
    GuardedSessionKeyExpiry,
    GuardedSessionKeyReplay,
    GuardedTokenBurnBypass,
    HarvestUnbacked,
    LstQueueBypass,
    RestakingSlashBypass,
    SessionKeyExpiry,
    SessionKeyReplay,
    TokenBurnBypass,
)

TARGET_SPECS.extend([
    TargetSpec("token-burn-bypass", "burn", TokenBurnBypass),
    TargetSpec("token-burn-bypass-guarded", "burn", GuardedTokenBurnBypass,
               guarded=True),
    TargetSpec("harvest-unbacked", "harvest", HarvestUnbacked),
    TargetSpec("harvest-unbacked-guarded", "harvest", GuardedHarvestUnbacked,
               guarded=True),
    TargetSpec("lst-queue-bypass", "lst-queue", LstQueueBypass),
    TargetSpec("lst-queue-bypass-guarded", "lst-queue", GuardedLstQueueBypass,
               guarded=True),
    TargetSpec("session-key-expiry", "session-expiry", SessionKeyExpiry),
    TargetSpec("session-key-expiry-guarded", "session-expiry",
               GuardedSessionKeyExpiry, guarded=True),
    TargetSpec("session-key-replay", "session-replay", SessionKeyReplay),
    TargetSpec("session-key-replay-guarded", "session-replay",
               GuardedSessionKeyReplay, guarded=True),
    TargetSpec("restaking-slash-bypass", "restaking", RestakingSlashBypass),
    TargetSpec("restaking-slash-bypass-guarded", "restaking",
               GuardedRestakingSlashBypass, guarded=True),
    TargetSpec("chain-account-confusion", "chain-account", ChainAccountConfusion),
    TargetSpec("chain-account-confusion-guarded", "chain-account",
               GuardedChainAccountConfusion, guarded=True),
])
DIFFERENTIAL_PAIRS.extend([
    ("token-burn-bypass", "token-burn-bypass-guarded",
     "a burn lowers the total supply without debiting the burner, so the "
     "remaining balances are no longer covered by the supply"),
    ("harvest-unbacked", "harvest-unbacked-guarded",
     "a harvest credits the strategy's own reported amount with no transfer "
     "behind it, so the harvester redeems value the vault never received"),
    ("lst-queue-bypass", "lst-queue-bypass-guarded",
     "a withdrawal queue is served last-in-first-out, so a request made later is "
     "paid while an earlier one is stranded"),
    ("session-key-expiry", "session-key-expiry-guarded",
     "a session key keeps spending after its expiry, so a leaked key never dies"),
    ("session-key-replay", "session-key-replay-guarded",
     "an authorised call does not consume its nonce, so the same authorisation "
     "executes twice"),
    ("restaking-slash-bypass", "restaking-slash-bypass-guarded",
     "an operator withdraws between a reported offence and the slash, so the "
     "slash finds no stake to seize"),
    ("chain-account-confusion", "chain-account-confusion-guarded",
     "a message is identified by its nonce only, so one addressed to another "
     "chain is credited here"),
])

# Four Solana / Token-2022 account classes: an unchecked PDA, an account read
# without its type tag, a CPI built from a caller-supplied account list, and a
# confidential transfer that records the plaintext amount.
from .solana_targets import (  # noqa: E402 -- after TargetSpec
    GuardedSolanaAccountConfusion,
    GuardedSolanaCpiAccounts,
    GuardedSolanaPdaUnchecked,
    GuardedToken2022Confidential,
    SolanaAccountConfusion,
    SolanaCpiAccounts,
    SolanaPdaUnchecked,
    Token2022Confidential,
)

TARGET_SPECS.extend([
    TargetSpec("solana-pda-unchecked", "solana-pda", SolanaPdaUnchecked),
    TargetSpec("solana-pda-unchecked-guarded", "solana-pda",
               GuardedSolanaPdaUnchecked, guarded=True),
    TargetSpec("solana-account-confusion", "solana-account",
               SolanaAccountConfusion),
    TargetSpec("solana-account-confusion-guarded", "solana-account",
               GuardedSolanaAccountConfusion, guarded=True),
    TargetSpec("solana-cpi-accounts", "solana-cpi", SolanaCpiAccounts),
    TargetSpec("solana-cpi-accounts-guarded", "solana-cpi",
               GuardedSolanaCpiAccounts, guarded=True),
    TargetSpec("token2022-confidential", "token2022", Token2022Confidential),
    TargetSpec("token2022-confidential-guarded", "token2022",
               GuardedToken2022Confidential, guarded=True),
])
DIFFERENTIAL_PAIRS.extend([
    ("solana-pda-unchecked", "solana-pda-unchecked-guarded",
     "the program writes and pays against an account the caller names instead "
     "of the PDA it derives, so the pool settles an obligation it never "
     "recorded (the missing-PDA-check shape)"),
    ("solana-account-confusion", "solana-account-confusion-guarded",
     "an account is read as a vault because ownership is checked but the type "
     "tag is not, so a user account's caller-chosen score is paid out of the "
     "pool (the account-type-confusion shape)"),
    ("solana-cpi-accounts", "solana-cpi-accounts-guarded",
     "a CPI is built from a caller-supplied account list, so the callee debits "
     "an account the signer does not own (the tampered-accounts shape)"),
    ("token2022-confidential", "token2022-confidential-guarded",
     "a confidential transfer writes the plaintext amount beside the "
     "commitment, so the amount the extension promises to hide is readable"),
])

_BY_NAME = {spec.name: spec for spec in TARGET_SPECS}


def available_targets() -> list[str]:
    return [spec.name for spec in TARGET_SPECS]


def get_spec(name: str) -> TargetSpec:
    if name not in _BY_NAME:
        raise KeyError(f"unknown target: {name} (known: {', '.join(available_targets())})")
    return _BY_NAME[name]


def make_target(name: str):
    """Instantiate a target by name.

    The static corpus is authoritative. A name it does not know may be a
    *proven* generated model in the content-addressed store; the fallback is lazy
    so an empty store has no effect on the static registry.
    """
    if name in _BY_NAME:
        return get_spec(name).cls()
    try:
        from ..lessons.generated import make_generated_target

        return make_generated_target(name)
    except KeyError:
        pass
    return get_spec(name).cls()


def differential_pairs() -> list[tuple[str, str]]:
    """Every vulnerable/guarded pair, as ``(vulnerable_name, guarded_name)``.

    The registry lists a guarded twin immediately after the vulnerable model it
    protects and with the same ``kind``, which is the only pairing rule: two
    engines that sweep the corpus (the differential and the metamorphic one) must
    agree on what a pair is, so the rule lives here rather than in each test.
    """
    pairs: list[tuple[str, str]] = []
    for i, spec in enumerate(TARGET_SPECS):
        if spec.guarded:
            continue
        if i + 1 < len(TARGET_SPECS) and TARGET_SPECS[i + 1].guarded \
                and TARGET_SPECS[i + 1].kind == spec.kind:
            pairs.append((spec.name, TARGET_SPECS[i + 1].name))
    return pairs
