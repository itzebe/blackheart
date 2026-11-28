# EVAA Web — mission report

**Program:** HackenProof — *EVAA Web* (in-scope target `https://app.evaa.finance/`, web scope)
**Date:** 2026-11-28
**Researcher:** BLACKHEART
**Verdict:** **NO PAYABLE FINDING.** The application's authentication and per-address
authorization are correctly implemented on every surface tested. One data-validation defect
was found and is recorded as `EVAA-WEB-01` (INFORMATIONAL, no security impact).

Raw request/response evidence and the re-runnable harness live in
[`evidence/RESULTS.md`](evidence/RESULTS.md) and [`evidence/scripts/`](evidence/scripts/).

---

## 1. Authorization and rules of engagement

Testing was confined to the published scope: the web application and the first-party API it
calls (`api.evaa.space`, `rewards.evaa.space`). Third-party services the app embeds
(swap.coffee, tonapi.io, LayerZero bridge, Storm, TON Connect bridge) were **not** tested.
No scanners were run, no brute force beyond a 12-word JWT secret check, no DoS, and every
account used was generated locally and belongs to the researcher (wallets A and B, §2).

One real write occurred, disclosed in §7: a single card application for the researcher's own
test wallet, created by a validation probe.

## 2. Target intelligence

| Fact | Value |
| --- | --- |
| Frontend | Vite/React SPA, 14.4 MB bundle, no sourcemap, Firebase Hosting (`evaa-protocol`) behind Cloudflare |
| First-party API | `https://api.evaa.space` (`/query/*`, `/check-proof`, `/generate-payload`, `/refresh`) |
| Rewards signer | `https://rewards.evaa.space/signcell` |
| Auth | TON Connect `ton_proof` → HS256 JWT (31-day `exp`) held in `localStorage` (`auth_jwt`) |
| Authz model | JWT carries `address`; every `/query/user|referral|vesting/{address}` route compares it to the path/body address |
| Wallet used | two locally generated v4r2 wallets (A, B) — no real user account touched |
| Rewards masters | TON `EQDM_gdr…DTDuC`, USDT `EQD22Fhy…SVD`, EVAA `EQBLjRyn…BdnM`; `assetId = sha256("TON"/"USDT"/"EVAA")` |
| Claim cell (from `evaafi/sdk`) | `op(32) ‖ queryId(64) ‖ signature(512) ‖ ref(userContractAddr ‖ coins)` |

## 3. What was tested and what held

### 3.1 TON proof authentication — held

The five properties a `ton_proof` verifier must enforce are all enforced:

1. **Address ↔ public key ↔ state_init.** Presenting wallet B's address with wallet A's key,
   A's signature, or A's state_init is rejected in every combination (`bind.mjs`).
2. **Payload.** A proof over a payload other than the one issued is rejected.
3. **Domain and length.** A proof signed for `evil.example`, `localhost`, a look-alike, or with
   a mismatched `lengthBytes` is rejected (`ab.mjs`, two rounds; `dom.mjs`).
4. **Freshness.** 15 minutes old is accepted, 1 hour is rejected; `timestamp=0` is rejected.
5. **Signature/type on refresh.** `alg:none` and 12 guessable HS256 secrets are rejected;
   `/refresh` refuses an access token (`Invalid token type`) and any forged token.

> **Correction recorded deliberately.** An intermediate harness in this session produced a
> "domain not verified" result. It was a bug in my own test helper (it hard-coded the signing
> domain while the label claimed otherwise). The corrected A/B test refutes it. See
> `evidence/RESULTS.md` §8. No domain-bypass report should be filed.

### 3.2 Per-address authorization — held

Every per-address read and write was requested with A's token against B's address:

```
GET  /query/referral/B       403 Current wallet address is not matched with Access Token
GET  /query/vesting/B        403
GET  /query/user/card/B      403
POST /query/user/card        user_address=B → 403
POST /query/user/save_init_data/B → 403
POST /query/referral/save    user_address=B → 403
```

The guard canonicalises addresses (bounceable `EQ…` and non-bounceable `UQ…` of the same
wallet are both accepted for that wallet), and no HTTP verb reaches the handler without the
guard (GET/HEAD only, both 403). No IDOR, no verb tampering.

### 3.3 Input handling — held

`pool` and `asset` are allow-listed (`must be one of …`, `must contain only letters`);
`wallet_address` must parse as a TON address; `[$ne]`-style payloads are stopped by the WAF.
No SQL/NoSQL injection, no SSRF (no endpoint fetches a caller-supplied URL), no file
inclusion, no template/RCE surface, no cookie session (Bearer only ⇒ no CSRF), and no
path traversal on the static host (SPA fallback only).

### 3.4 Frontend — no injection sink

Every one of the 20 `dangerouslySetInnerHTML` occurrences was enumerated and is a library
internal: React's DOM property/error handling (13), a Radix Select `<style>` with a static
scrollbar CSS string, Recharts prop-exclusion lists (4), a chart-theme `<style>` built from a
constant theme table, and a styled-components prop regex. The three `eval(` sites are
lottie-web's After Effects expression evaluator and a bundled JS sandbox — they evaluate
animation expressions from shipped JSON, not user input. `insertAdjacentHTML` is p5.js
accessible-output markup, `new Function` is the webpack bootstrap, `srcdoc` is a string in a
fingerprinting word-list. Navigation sinks (`window.open`, `location.href`) use fixed hosts or
`noopener,noreferrer`; the bridge button appends the current query string to the fixed
`https://app.evaa.finance/bridge` origin. URL parameters the app reads (`?referral=`, `?ft=`, `?pool=`,
bridge constraints) reach React as text, not HTML. No app-level XSS was found. The embedded
Alchemy/Ankr keys are public client keys with no security impact (explicitly out of scope).

### 3.5 Public endpoints — by design

`/query/leaderboard*`, `/query/rewards/{addr}`, `/query/distributions/{addr}`,
`/query/nft/2/{addr}`, `/query/nft/vouchers/{addr}` and `/query/historical/*` are
unauthenticated and return leaderboard/market data. That is the leaderboard's purpose; the
material that is *not* public (referral tree with rewards, vesting schedules, card status) is
behind the address-bound JWT and was correctly refused cross-address.

### 3.6 Second pass — further negative results

- **No cache poisoning / deception.** Every authenticated JSON response carries
  `cf-cache-status: BYPASS`, and a path-suffix attack is impossible because the address segment
  is validated (`/query/vesting/<addr>.css` → `400 Invalid TON address`). Only the generic 404
  page is cached (`HIT`, no user data).
- **Payload issuance semantics.** A payload must be one the server issued (a random 64-hex
  payload → 500); an issued payload can be reused (no nonce consumption), so replay is bounded
  only by the freshness window — reported as hardening, not a finding (a captured proof is a
  local/MITM attack, explicitly out of scope).
- **`network` is a label.** `network:"-3"` with a mainnet address still authenticates; it does
  not change the decision. `network:"0"` is rejected by validation.
- **Reward claim cannot pay the caller.** `RewardUser` stores `userAddress` in its own data and
  its address is derived from that data (`rewardUserConfigToCell` in `evaafi/sdk`), and the
  claim body carries the user-contract address, so a signed cell is only usable against the
  contract that belongs to that user. `/signcell` needs no auth, but signing for a user can only
  ever pay that user — no theft primitive. (A leaked signer key could over-pay users and drain
  the master, which is a treasury risk, not a web attack.)
- **`startapp` parameters are allow-listed.** `url=` is resolved through a fixed map
  (`{supply_usdt_pool_main: "/token/USDT?from=Supply&pool=Main"}`), unknown keys redirect
  nowhere; `catalog_source=` only toggles the Telegram wallet filter; the referral value is
  passed to React as text.
- **Referral body shape.** `POST /query/referral/save` takes
  `{referral_address, user_address, telegram_id?}`; `referral_address` must be a **TON address**
  (a slug → `400 Invalid TON address`), so the URL's `?referral=` value is an address. With a
  valid address the endpoint times out to `504`, which is the same write-path outage seen on
  every other write endpoint.

## 4. Finding recorded

**`EVAA-WEB-01` — `currency` is not validated against the card currency enum (INFORMATIONAL).**
`POST /query/user/card` enforces `country` (ISO-3166 α3) and `email` but accepts any string as
`currency`; `currency:"XXX"` returns `200 {"status":"ok"}` and persists an application.
No confidentiality, integrity or availability impact on its own: the value is display/issuance
data for the applicant's own record, and the request is still bound to the caller's wallet.
It is worth fixing because a downstream card-issuance call keyed on that field would receive
an invalid denomination. Recorded through `blackheart findings`; not submitted to the program.

## 5. Surfaces that could not be assessed (honest list)

| Surface | Why | What would be needed |
| --- | --- | --- |
| `POST /signcell` (reward claim signing) | Returns `500 Internal error` for any address with no accrued rewards; it never signs a claim without a reward record | A wallet with real accrued EVAA rewards (deposit/borrow), or the reward contract's source |
| `POST /query/user/save_init_data/{addr}` (Telegram linking) | `500` for every body, including a well-formed `initData` with a hash computed over the wrong bot token, so validation cannot be distinguished from a broken write path | A real Telegram Mini App `initData` (requires a Telegram client) |
| `POST /query/referral/save` (referral binding) | Upstream `504` after ~10 s, every payload | The endpoint to be healthy |
| Card eligibility policy | Cannot tell whether a zero-activity wallet *should* be able to apply; the application was accepted | The program's published card eligibility rules |
| On-chain EVAA contracts, mobile apps | Out of scope for this web program | — |
| `rewards.evaa.space` internals | Only `/signcell` is referenced by the client | — |

## 6. Operational note for the program (not a finding)

The API's write paths were failing during this session (`referral/save` 504;
`utm/save`, `save_init_data`, `bridge` 500). The client surfaces these as generic errors. It is
worth checking whether the write backend was degraded on 2026-11-28 — it is why three of the
most interesting flows could not be tested.

## 7. Data created during testing (disclosure)

| What | Detail |
| --- | --- |
| Card application | wallet `EQBLnk5fDPZB-bmiUcXLVQ9dgynYua_hm1K-nhPpLrt4F5BB`, country `USA`, currency `XXX`, no email, no Telegram id, created by the `EVAA-WEB-01` probe |

No other records were created. No real user's data was read or modified; the leaderboard
listing was the only cross-user data observed, and it is published by the application.

## 8. Recommendation to the program (defensive)

1. Validate `currency` against the same enum the UI offers.
2. Return `401`/`400` instead of `500` for a proof or `initData` that fails verification; the
   current generic error hides which control fired.
3. Track `payload` nonces (or shorten the proof freshness window to ~5 minutes) so a captured
   proof cannot be replayed within the window.
4. Issue a short-lived access token with a rotating refresh token; both currently carry the
   same 31-day `exp`, so a stolen refresh token is valid as long as the access token.
5. Repair the write endpoints and add an alert on their 5xx rate; three reward/referral flows
   are currently unusable and fail closed silently.

## 9. Retest plan (in priority order, for when the write path is healthy)

1. **Referral re-binding (highest value).** `POST /query/referral/save` with
   `{referral_address: R1, user_address: <own>}` then again with `R2` after the first succeeds.
   If the second call overwrites the first, an attacker can capture a user's referral
   attribution (10 % of their fees) by getting them to open `?referral=<attacker>` *after* they
   already joined under their own referrer. Also test: does it accept a user who already has a
   referrer, and does it accept `referral_address == user_address` (self-referral)?
   Every test uses two throwaway wallets, so no real user's tree is touched.
2. **Telegram re-linking.** `POST /query/user/save_init_data/{own}` twice with two different
   `initData` payloads (two Telegram accounts). If the second replaces the first without
   refusal, a stolen session can move a wallet's XP binding. Needs a real Telegram client.
3. **Card re-application.** `POST /query/user/card` twice for the same wallet with different
   `email`/`telegram_id`. `GET` reports `wallet_exists`, so the question is whether the second
   POST is refused or silently overwrites KYC contact data.
4. **`/signcell` with accrued rewards.** With a wallet that has real accrued rewards, confirm
   that the returned cell's amount equals the accrued balance and that a second request after a
   claim returns the reduced balance (no stale amount).
