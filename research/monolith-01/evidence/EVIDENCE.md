# MONOLITH-01 evidence — 2026-11-21

RPC: https://ethereum-rpc.publicnode.com  (block ~26,460,000, timestamp 1795275695)

## Provenance (runtime length / solc CBOR metadata hash)
V1 Lender 0xf8B3..49c9        19162  metadata 6e1cf6dff9cdbfa4af9d16da9c4d8d53582884c8734a9fe51d8a58373806cd64  == main@3511ab5
V1 InterestModel 0x5B67..C113  1729  metadata ae162d339ad1e703158c559d25cfd3bcab228f75e9374b56f515f9f68739b211  == main@3511ab5
V2 Lender 0x4ed5..6a15        19400  metadata 0187d9cfd3615d32b6c01d9307ccc02f59147c8e548f7c5ed13375579b2daf7a  == dev@5579b65
V2 InterestModel 0x77Fb..Ad6D  1761  metadata c6d7dcf8e361c6a2253d9f1e63d904475fbc832a1334a0ebedeb4a9d92e0543f  == dev@5579b65
V2 Factory 0xc68F..f931        5071  diff vs dev build = 3 library addresses + 2 immutables only
V2 Lens 4895, Metadata 13549    exact vs dev

## Live aggregates
invUSD  supply 340628.80  free 2556.23  paid 232678.24  psm 106633.47  localReserves 1239.14  coll 100545.47 sINV  rate 14.81%  targets 1500/3500  expRate 573038343716  feeBps 0
V2-2    supply 6475616.57 free 200107.17 paid 270121.48 psm 6005388.22 localReserves 0.30   coll 386.28 wstETH   rate 0.519%  targets 500/9500  feeBps 5000
V1-1    supply 0  free 0  paid 0  psm 0  expRate 4011268406018 (2-day half-life)  lastAccrue 1777325375

## Conservation law (V2-2, exact)
supply + localReserves + globalReserves = 6475616.570 + 0.304 + 0 = 6475616.874
totalFreeDebt + totalPaidDebt + freePsmAssets = 200107.17 + 270121.48 + 6005388.22 = 6475616.87

## Empty-market rate simulation (V1 InterestModel, deployed pure function)
calculateInterest(totalPaidDebt=0, lastRate=2e16, timeElapsed=17950320, expRate=4011268406018, ratio=0, 2000, 4000)
=> growthDecay = wadExp(-4.011e12*1.795e7) = 0 -> clamped to 1 -> currBorrowRate = 2e34 > uint88.max -> returns (2e16, 0). Rate cannot grow.
