#!/usr/bin/env python3
import subprocess, itertools, os
CAST = os.path.expanduser("~/.foundry/bin/cast")
TARGET = "2c498b71"

names = [
 "migrateDelistClaims","initializeDelistClaims","resetDelistClaims","finalizeDelist",
 "setDelistCloseDelaySeconds","delistCloseDelaySeconds","initializeDelistClaimEpoch",
 "sweepDelistClaimResidual","delistClaimsFinalizedAt","registerDelistClaims",
 "settleDelistClaims","closePositionForAccounts","abortDelist","delistPerpetual",
 "delistPerpetualAtSettlementPrice","delistEpoch","delistClaimRatioE18",
 "delistClaimRatioLocked","outstandingDelistClaimE18Raw","registeredDelistClaimTotalE18Raw",
 "delistClaimsOpenAt","delistClaimsActive","delistClaimDistribution","delistClaimShortfallE18Raw",
 "projectedDelistClaimRatioE18","delistFallbackSettlementStarted","delistingPrice","delistIndex",
 "delistedAt","delisted","setBackstopVault","backstopVault","setBackstopTriggerMarginFraction",
 "backstopTriggerMarginFractionE18","completeBackstopInheritance","flagBankrupt","clearBankruptFlag",
 "bankruptFlagged","bankruptFlaggedCount","setBankruptcyDeficitDustFloor","setBankruptcyGateDisabled",
 "effectiveBankruptcyDeficitDustFloorE18","setMaxBatchesPerGlobalIndexUpdate",
 "maxBatchesPerGlobalIndexUpdate","batchesSinceGlobalIndexUpdate","accountFundingAdjustedEquity",
 "getAccountBalance","isAccountAdlEligible","setOracle","setEvaluator","addresses",
 "initializeBinaryFutureMarketFlag","initializeBinaryFullCollateralBoundsEligibility",
 "initializeDelistCloseDelay","setTradingStatus","isTradingAllowed","isBinaryFutureMarket",
 "updateGlobalIndex","settleFundingForAccounts","setFundingRate","setOffChainFundingRate",
 "setMaintenanceMargin","setInitialMargin","transferAccruedFee","setDefaultMakerFee",
 "setDefaultTakerFee","defaultMakerFee","defaultTakerFee","addMargin","removeMargin",
 "removeMarginUpTo","adjustLeverage","trade","setSignatureVerifier","setTrustedForwarder",
 "setPriceOracle","setMarginBank","setFeePool","setMarginMath","setFunder",
 "oracleMaxStalenessSeconds","maxBatchesPerGlobalIndexUpdate","emergencyStopTradingAtCutoff",
 "setDelistClaimFundingGrace","delistClaimFundingGraceSeconds","DELIST_CLAIM_FUNDING_GRACE_SECONDS",
 "initializeDelistClaimsEpoch","resetDelistEpoch","delistClaimEpoch","setDelistEpoch",
]
types = ["()","(uint128)","(address)","(bool)","(uint256)","(int256)","(address[])","(uint128,uint128)"]

sigs = []
for n in names:
    for t in types:
        sigs.append(n+t)
# also a few multi-arg
sigs += [
 "setDelistCloseDelay(uint128)","initializeDelist(uint128)","setDelistClaimGrace(uint128)",
 "closePositionForAccounts(address[])","settleDelistClaims(address[])","registerDelistClaims(address[])",
 "initializeDelistClaimPopulation(uint128,uint128,uint256)","finalizeDelistClaimPopulation(uint128,uint128,uint256)",
 "setBackstop(address,uint128)","setBackstopConfig(address,uint128)",
 "backstopVault()","backstopTriggerMarginFractionE18()","setBackstopVault(address)",
]
p = subprocess.run([CAST,"sig"]+sigs, capture_output=True, text=True)
found=[]
for s in sigs:
    r = subprocess.run([CAST,"sig",s],capture_output=True,text=True)
    if r.returncode==0 and r.stdout.strip()[2:]==TARGET:
        found.append(s)
print("MATCH:", found if found else "none")
