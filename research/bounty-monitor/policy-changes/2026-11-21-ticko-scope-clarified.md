# Ticko — official policy verified, standing ambiguity resolved

- **Retrieved:** 2026-11-21T11:57:06Z
- **URL:** https://docs.ticko.xyz/resources/ticko-bug-bounty.md
- **HTTP:** 200
- **Bytes:** 11640
- **SHA-256:** `d4cab356f5a22ade72629ba886b55c7cab54c2cba9be831888ee8a8e27b9de2c`

## What the official page says (verbatim)

> Do **not** test on Ticko Mainnet or any production system. Use [Ticko Testnet](https://docs.ticko.xyz/testnet-guide) or another non-production environment. Reports based on testing in production are disqualified.

> **Ticko Mainnet (Beta)**: security vulnerabilities that could cause:

> **About Beta**: Ticko Mainnet (Beta) uses real funds, so vulnerabilities that affect it are assessed by Mainnet standards. Beta limits published before a report is submitted, such as the deposit cap, are not vulnerabilities in themselves, but a way to bypass them is.

Prohibited activity includes:

> * Testing on Mainnet or any production system.

Submission and payout:

> * **Direct submission**: Send your report directly to Ticko's security email, not through a third-party bug bounty platform, unless Ticko announces otherwise.

> * **Payout verification**: Complete any applicable KYC/KYB checks, sanctions screening, and payout procedures, and be able to receive the reward in USDT through a method and network Ticko designates.

## The ambiguity, resolved

The prior restriction was "Testnet only unless current official rules clearly
authorize Mainnet/Beta/production". The page resolves it without authorizing
production testing:

- **Impact scope** includes Ticko Mainnet (Beta) and Ticko Testnet.
- **Testing scope** is Testnet only; testing on mainnet or any production system
  is prohibited and disqualifies the report.

So the correct reading is: *code and impacts of Mainnet (Beta) are in scope,
but they must be demonstrated on Testnet or another non-production
environment.* No mainnet, beta or production testing is authorized.

## Eligibility facts

| field | value | basis |
| --- | --- | --- |
| AI-agent participation | **unknown** | the page does not mention agents; silence is not permission |
| Direct submission | yes | security@ticko.market, not a third-party platform |
| KYC | yes | KYC/KYB + sanctions screening before payout |
| Nigeria eligibility | **unknown** | not stated on the page |
| Rewards | up to 200,000 USDT Critical, 25,000 High, 3,000 Medium, 50 Others | reward table |

## Consequence for the monitor

`ticko` stays `TESTNET_ONLY` and monitor-only. The registry now reads the
official Markdown page instead of a community GitHub issue, so a real policy
change is detected against the source that governs it, and the page's chrome no
longer produces false `policy_changed` events.
