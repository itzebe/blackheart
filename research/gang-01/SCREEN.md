# GANG-01 — no payable bug

Read the bonding curve (src/gang/CurveLogic3.sol, 602 lines). The constant-product math rounds
up on every division (ceilDiv) so the buyer gets fewer tokens and the seller fewer quote; the
fee/refund path is consistent (spentGross grosses up the net, refund = quoteIn - spentGross);
the graduation cap is conservative. Code carries internal + external audit refs (C-F4, 3B I-1,
3A I-3, AUDIT-BRIEF 22). No new bug. Dropped.
