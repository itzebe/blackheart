# Official scope capture — Sky (MakerDAO), Immunefi

Retrieved **2026-11-19**.

- Policy page: `https://immunefi.com/bug-bounty/sky/`
- Raw HTML: `sky-scope-raw.html` — 372,777 bytes,
  SHA-256 `b92f5a918548953edea098b0047ab959775d65aff19861b59b8ac9d1a463753c`
- Text extract: `sky-scope.txt` (page-1 only, see the warning below)
- Streamed RSC payload: `sky_rsc.txt` (174,154 chars)
- **Canonical asset list: `../evidence/immunefi-sky-assets.json` (258 entries)**

## ⚠ Extraction warning — read this before trusting any count

The rendered HTML exposes only page 1 of the asset table, and `?page=N` returns byte-identical
HTML for every N. The table is client-rendered.

**Two failed parses happened before the correct one, and both produced wrong numbers:**

1. Parsing the rendered HTML → **12 assets**. Misses every PAS/PAU asset.
2. Regexing `{"id":"…","url":"…","type":"…","addedAt":"…","revision":…,"description":"…"}`
   out of the RSC payload → **42–43 assets**. This silently matched the *audit* objects
   (`{"id":"…","url":"…","date":"…","auditor":"…"}`), and because audit records are not assets
   it also spliced a fragment of the audit array into a fake "MCD_DAI" URL. The number looked
   plausible and was wrong.

**The correct method** is to locate `"assets":[` in the payload and **brace-match the JSON
array**, then `json.loads` it. Real asset IDs are cuid strings (`2kCFFozzMVPDeP2r7Je2mj`), not
numeric — that is the tell that the regex was matching the wrong object type.

**True in-scope count: 258 assets** (254 `smart_contract`, 4 `websites_and_applications`).
Independently confirmed by the page's own sidebar: "Total Assets in Scope — 258"
(present in `sky-scope-raw.html`). The same sidebar gives "Total Impacts in Scope — 26" and
"Total paid 727.7k from 25 paid reports".

## Material eligibility facts (from the program payload)

- **`isPayToSubmit: true`, `payToSubmitFeeUsdc: 50`** — Sky charges a **$50 submission fee**.
  Any submission costs money before triage. Weigh this before reporting a low-confidence finding.
- **`proofOfConceptType: "required"`** — a PoC is mandatory at every severity.
- **`primacy: "primacy_of_rules"`** — the program runs strictly on its stated terms; there is no
  primacy-of-impact route to bend the scope.
- **`reductionPercentage: 25`**, `attackTimeInterval: 1`.
- **`isSafeHarborActive: false`**.
- Reward bands (smart contract): Critical $150,000–$10,000,000 at 10 % of funds affected;
  High $5,000–$100,000; Medium $5,000 fixed; Low $1,000 fixed. Web/app: Critical ≤$100,000,
  High $5,000, Medium $2,500.

### Prohibited activities (verbatim)

> - Any testing on mainnet or public testnet deployed code; all testing should be done on
>   local-forks of either public testnet or mainnet
> - Any testing with pricing oracles or third-party smart contracts
> - Attempting phishing or other social engineering attacks against our employees and/or customers
> - Any testing with third-party systems and applications (e.g. browser extensions) as well as
>   websites (e.g. SSO providers, advertising networks)
> - Any denial of service attacks that are executed against project assets
> - Automated testing of services that generates significant amounts of traffic
> - Public disclosure of an unpatched vulnerability in an embargoed bounty

This mission performed **read-only** `eth_call`/`eth_getStorageAt`/`eth_getCode`/`eth_getLogs`
against public RPCs — no transaction was signed or broadcast, no state was modified, no oracle
was queried, and no service was load-tested. That is passive observation of public chain state,
not "testing deployed code". It is recorded here so the distinction is explicit rather than
assumed.

### Additional exclusions (verbatim, custom)

> - All impacts relying on attacks involving the depegging of an external stablecoin where the
>   attacker does not directly cause the depegging due to a bug in code
> - Impacts that rely on the governance approval of a malicious spell or governance crafting
>   malicious code
> - Impacts involving the deprecated Emergency Shutdown Module

Default smart-contract exclusions also cover: incorrect third-party oracle data (not excluding
oracle manipulation/flash-loan attacks), impacts requiring basic economic/governance attacks,
lack of liquidity, Sybil attacks, **centralization risks**, **best-practice recommendations**,
**feature requests**, and impacts on test/config files.

## Severity scale

Critical $10,000,000 · High $1,000,000 · Medium $50,000 · Low $5,000.
No submission fee, no KYC. PoC required.

## Impacts in scope (verbatim, Critical)

- Manipulation of governance voting result deviating from voted outcome and resulting in a
  direct change from intended effect of original results
- Protocol insolvency
- Direct theft of user funds
- Permanent freezing of funds
- Direct theft of any user funds, whether at-rest or in-motion, other than unclaimed yield
- Retrieve sensitive data/files from a running server such as /etc/shadow, database passwords,
  and blockchain keys (this does not include non-sensitive environment variables, open source
  code, or usernames)
- Taking state-modifying authenticated actions (with or without blockchain state interaction) on
  behalf of other users without any interaction by that user, such as, changing registration
  information, commenting, voting, making trades, withdrawals, etc.
- Malicious interactions with an already-connected wallet such as modifying transaction arguments
  or parameters, substituting contract addresses, submitting malicious transactions
- Execute arbitrary system commands, only when allowing access to sensitive data or causing
  financial losses
- Prevention of governance participation despite design parameters providing participation rights
- Subdomain takeover with already-connected wallet interaction, only for subdomains that are not
  used for testing

High includes "Theft of unclaimed yield", "Permanent freezing of unclaimed yield" and "Subdomain
takeover without already-connected wallet interaction". "Smart contract fails to work correctly,
but doesn't lose value" is listed at **low**.

## The 258 assets, by repository group

| Group | Count |
|---|---|
| dss-interfaces | 62 |
| other / web property | 31 |
| diamond-pau | 28 |
| rwa-toolkit | 13 |
| dss (MakerDAO core) | 12 |
| dss-emergency-spells | 12 |
| arbitrum-dai-bridge | 10 |
| dss-flappers | 10 |
| dss-gem-joins | 8 |
| starknet-dai-bridge | 8 |
| optimism-dai-bridge | 6 |
| dss-allocator | 5 |
| dss-direct-deposit | 5 |
| lockstake | 5 |
| op-token-bridge | 5 |
| PAS | 4 |
| dss-psm | 4 |
| endgame-toolkit | 4 |
| sky-oapp-oft | 4 |
| usds | 3 |
| arbitrum-token-bridge | 2 |
| dss-lite-psm | 2 |
| pau-administered-agent | 2 |
| protego | 2 |
| sky | 2 |
| sp-beam | 2 |
| vote-delegate | 2 |
| pau-assemblers | 1 |
| sdai | 1 |
| stusds | 1 |
| subproxy-methods | 1 |
| value-registry | 1 |
| **Total** | **258** |

The authoritative per-asset list, with URLs, is `../evidence/immunefi-sky-assets.json`.

## Scope facts that shaped the mission

1. **`SwapAssetFacet` is NOT in scope.** Verified against the 258-entry list: no `SwapAsset` or
   `swap-asset` entry exists. It is deployed
   (`0xdEF461199cAd81c65AbA3Ab406743fC40c68C5B6`, 6122 B, `VERSION()=1.0.0`) and is the largest
   post-audit addition, but a finding there would be **ineligible**.

2. **Scope pins commits, not just files.** The L2 entries pin the *audited* commits
   (`L2_ADMINISTERED_AGENT_FACTORY` → `5e6b52f`, `L2_PAU_Factory` → `cbf71b2`) while the
   deployment registry ships newer builds (`6d09622`, `b0b7efd`). "Deployed code is unaudited"
   therefore does not imply "unaudited code is in scope".

3. **The non-agent surface is far larger than the mission covered.** The agent stack (PAS, PAU,
   agent factory, assembler, subproxy, value registry ≈ 37 assets) is a small fraction of 258.
   The MakerDAO core, the five bridge families, `lockstake`, `dss-allocator`,
   `dss-emergency-spells`, `protego`, `sp-beam`, `sky-oapp-oft` and the `rwa-toolkit` conduits
   are all in scope and were **not** reviewed.

## Commit identity vs deployment (PAS)

`git diff --stat 947e71c 5263f26 -- src/` is **empty**: the in-scope commit and the deployed
commit share identical `src/`. `947e71c` is also the exact commit audited on 2026-08-05, and the
deployed runtime bytecode matches the compiled source byte-for-byte (see
`../contracts/DEPLOYMENT_IDENTITY.md`). For PAS, **in-scope = audited = deployed**, proven three
ways.
