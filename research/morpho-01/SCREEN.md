# MORPHO-01 — no payable bug

Read the PreLiquidation periphery (195 lines) and the Morpho core shape (557 lines).
Pre-liquidation: profit >= 0 because preLIF >= 1; the safety is enforced by Morpho
withdrawCollateral (reverts if the position goes unhealthy); repaidShares > borrowShares reverts.
Morpho Blue core + periphery are heavily audited. No new bug. Dropped.
