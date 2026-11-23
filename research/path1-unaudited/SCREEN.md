# PATH 1 — funded + open-source + unaudited + no bounty

Goal: a funded protocol with **no** security programme (so no audit), find a real bug, disclose
privately.

## Searches run

1. **DefiLlama, 2026-listed, TVL >= $5M, Solidity chains, no `security.txt`, no audit mention on
   the homepage.** 112 candidates -> 45 with no security.txt + no audit mention.
2. **GitHub, new starred Solidity repos** (`language:Solidity stars:>25 created:>2026-01-01`):
   34 repos. DeFi-relevant: `gangfun/gang-launchpad` (audited), `imbue-bit/no_JIT` (audited),
   `usepincerorg/pincer` (audited), `Capminal/capminal-contracts` (no audit),
   `Wadoozie/SmartContracts` (DAO), `spacem-world/spacem-contracts`,
   `eez-association/eez-core-protocol`.

## Result — no viable target

- **The "no audit mention" heuristic is noisy.** Monolith ($8M CDP) shows no audit on its
  homepage but its `/security` page has "audits, bug bounty program" -> it has a programme.
  Most funded protocols are the same: audited, with a bounty.
- **The genuinely unaudited, open-source ones are micro-cap.** `Capminal/capminal-contracts` is
  open-source (MIT), unaudited, deployed on Base, with a `SECURITY.md` — but **$CAP is a $37k
  FDV / $27k liquidity micro-cap** (1e27 supply, $0.000064). `Wadoozie/SmartContracts` is a DAO
  token, not in DefiLlama. Neither holds meaningful capital, so no bug there is payable.

**Conclusion:** funded + open-source + unaudited + no-bounty is essentially empty. The funded
protocols are audited (that is why they can afford a programme); the unaudited ones are micro-cap
or closed-source. The search itself is the finding.
