# EVAA Web — captured results (2026-11-28)

All requests were made against `https://api.evaa.space`, `https://rewards.evaa.space`
and `https://app.evaa.finance`. Wallets A and B are generated locally from fixed
mnemonics (`abandon` ×24, `ability` ×24) and are controlled by the researcher:

```
A  EQBLnk5fDPZB-bmiUcXLVQ9dgynYua_hm1K-nhPpLrt4F5BB   (v4r2, wc 0)
B  EQCM7QQZpIT8fgxz5NZtsBXZuNamxIpjiJ5dDISZtEc27Lnj
```

Re-run with `scripts/*.mjs` (`npm i @ton/ton @ton/crypto @ton/core` first).

## 1. Host / stack

```
GET https://app.evaa.finance/
HTTP/2 200
cache-control: no-store
last-modified: Wed, 25 Nov 2026 20:30:12 GMT
vary: x-fh-requested-host, accept-encoding
server: cloudflare           (Firebase Hosting origin: x-fh-requested-host)
974-byte SPA shell -> /assets/index-BJWgZ-xp.js (14,445,514 bytes), no sourcemap
/__/firebase/init.json -> projectId evaa-protocol, databaseURL "" (no RTDB),
                          storageBucket evaa-protocol.firebasestorage.app
storage bucket listing -> 404 ; no Set-Cookie anywhere ; no path traversal
```

## 2. Authentication: TON Connect ton_proof -> HS256 JWT

```
POST /generate-payload                -> {"payload":"<64 hex>"}
POST /check-proof {address,network,public_key,proof{...}} -> {"token","refreshToken"}
JWT claims: {exp, address, type:"access"|"refresh", isMultisig:false, iat}  (exp-iat = 31 d)
```

`scripts/proof.mjs` — legitimate login succeeds (200, token address == A).

`scripts/ab.mjs` — binding matrix, two rounds, identical results:

```
send domain=app.evaa.finance signed=app.evaa.finance payload=issued      200 TOKEN
send domain=evil.example    signed=evil.example    payload=issued       500 rejected
send domain=app.evaa.finance signed=evil.example   payload=issued       500 rejected
send domain=app.evaa.finance signed=app.evaa.finance payload=TAMPERED   500 rejected
```

`scripts/bind.mjs` — address binding:

```
legit: addr B, si B, sign B, pub B        200  TOKEN.address=B
addr B, si B, sign A, pub A               500
addr B, si B, sign A, pub B               500
addr B, si A, sign A, pub A               500
addr B, no si, sign A, pub A              500
```

`scripts/dom.mjs` — domain value and lengthBytes:

```
domain="app.evaa.finance"                200 TOKEN ISSUED
domain="evil.example"                    500 rejected
domain="localhost"                       500 rejected
domain="app.evaa.finance.evil.example"   500 rejected
domain="a"                               500 rejected
domain="app.evaa.finance" lenBytes=1     500 rejected
domain="app.evaa.finance" lenBytes=999   500 rejected
```

`scripts/window.mjs` — freshness (fresh payload each time):

```
-1min 200 | -5min 200 | -15min 200 | -1h 500 | -1d 500 | -7d 500 | -30d 500
timestamp=0 500 ; timestamp=now+10y 200 (the timestamp is signed, so not attacker-extendable)
```

`scripts/replay.mjs` — the same proof is accepted twice (payload is not a single-use nonce;
replay is bounded by the ~15-60 min freshness window).

`scripts/jwt.mjs` — alg:none and HS256 with 12 guessable secrets -> `401 Invalid access token`.

`scripts/refresh.mjs`:

```
valid refresh A      200 (new token, same address)
access token A       401 {"error":"Invalid token type"}
forged alg:none B    401 {"error":"Invalid refresh token"}
forged HS256 B       401 {"error":"Invalid refresh token"}
```

## 3. Per-address authorization

`scripts/idor.mjs` (A's token, address B):

```
/query/referral/B                       403 Current wallet address is not matched with Access Token
/query/vesting/B                        403
/query/user/card/B                      403
/query/user/referral/percent/B          403
POST /query/user/save_init_data/B       403
POST /query/referral/save  user_address=B 403
/query/nft/2/B                          200 (public: on-chain NFT data)
/query/rewards/storm/B                  200 (public leaderboard data)
```

Address canonicalisation: A's own address in bounceable `EQ…` and non-bounceable `UQ…`
forms both return 200 (the guard compares canonically, not by string).

`scripts/verb.mjs` — GET/POST/PUT/PATCH/DELETE/OPTIONS/HEAD on `/query/referral|vesting|user/card/B`:
only GET and HEAD are routed, both 403. No verb-tampering bypass.

`scripts/card4.mjs` — `POST /query/user/card` with `user_address=B` and A's token -> 403.

## 4. Input validation

`scripts/probe.sh`, `scripts/nosql.sh`:

```
asset=ton'                400 Asset must contain only letters (a-z, A-Z).
pool=main'                400 pool must be one of the following values: main, lp, alts, stable
user_address[$ne]=1       403 (Cloudflare WAF)
```

No SQL/NoSQL injection observed; parameters are allow-listed.

## 5. Public (unauthenticated) endpoints

`/query/leaderboard`, `/query/leaderboard/mining/address_info?wallet_address=`,
`/query/rewards/{addr}`, `/query/distributions/{addr}`, `/query/nft/2/{addr}`,
`/query/nft/vouchers/{addr}`, `/query/historical/*`, `/query/distributions/list`,
`/query/ping` — all return leaderboard/market data by design; no wallet-secret material.

## 6. Endpoints that fail closed (observed 2026-11-28)

```
POST /query/referral/save           500 {"error":"Request failed with status code 504"}  (~10 s)
POST /query/user/utm/save           500 {"status":"error","error":"An unknown error occurred"}
POST /query/user/save_init_data/{a} 500 {"status":"error","error":"An unknown error occurred"}  (every body, incl. well-formed initData with a wrong-token hash)
POST /query/user/bridge             500 {"status":"error","error":"Could not save bridge transaction"}
POST https://rewards.evaa.space/signcell  500 {"message":"Internal error"} for any address without accrued rewards
```

These are reliability failures, not authorisation bypasses: nothing was written.

## 7. The one concrete defect

`POST /query/user/card` validates `country` (ISO-3166 alpha-3) and `email` but does **not**
validate `currency` against the UI enum (USD/EUR/GBP/SGD/JPY/AUD/CAD/CHF/AED/THB):

```
POST /query/user/card {"user_address":A,"country":"USA","currency":"XXX"} -> 200 {"status":"ok"}
```

No security impact (a card application with a nonsense denomination). The record created by
this test is disclosed in the mission report: wallet A, country USA, currency XXX, no email.

## 8. Refuted lead (recorded so it is not re-derived)

An earlier harness in this session reported "ton_proof domain not verified". That was a
**harness bug**: the helper hard-coded the signing domain to `app.evaa.finance` while the
label claimed a different domain. The corrected A/B test (§2, `ab.mjs`, two rounds) shows the
server rejects a proof whose signed domain differs from the declared domain, and rejects a
`lengthBytes` that does not match the domain length. Do not report a domain bypass.

## 9. Token lifetime (`scripts/claims.mjs`)

```
token        {"exp":1798551687,"address":"EQBLnk5f…F5BB","type":"access","isMultisig":false,"iat":1795873287}  life 31.00 d
refreshToken {"exp":1798551687,"address":"EQBLnk5f…F5BB","type":"refresh","isMultisig":false,"iat":1795873287} life 31.00 d
```

Access and refresh share one 31-day `exp`; refresh is not rotated on use (`/refresh` returns a
new access token with the same expiry window).

## 10. Frontend sink enumeration (all 20 `dangerouslySetInnerHTML`, all 3 `eval(`)

React DOM property/error handling ×13; Radix Select `<style>` static scrollbar CSS;
Recharts `_excluded` prop lists ×4; chart-theme `<style>` from a constant theme table;
styled-components prop regex. `eval(`: lottie-web After Effects expression evaluator ×2 and a
bundled JS sandbox (`Script.prototype.runInThisContext`) ×1 — none consumes user input.

## 11. Second pass (same day, after the workspace was rebuilt)

`scripts/cache.mjs` — cacheability of authenticated responses:

```
unauth           401  cf-cache-status BYPASS
auth             200  cf-cache-status BYPASS   {"ok":true,"vestings":[]}
/query/vesting/<A>.css  400  cf-cache-status BYPASS  {"messages":["Invalid TON address"]}
/query/vesting/<A>/x.css 404 cf-cache-status HIT (generic HTML error page only)
```

`scripts/final.mjs` — payload and network semantics:

```
issued payload, network -239             200 TOKEN
issued payload, network -3               200 TOKEN      (network is a label)
issued payload, network 0                500
RANDOM 64-hex payload (never issued)     500            (payload must be server-issued)
issued A payload used for A again        200 TOKEN      (payload not consumed)
```

`scripts/ref2.mjs` — the real referral body shape (the client sends
`{referral_address, user_address, telegram_id?}`):

```
{referral_address:"abc123", user_address:A}   400 {"messages":["Invalid TON address"]}
{referral_address:"abc123"}                   400 {"messages":["Invalid TON address"]}
```

So `referral_address` must be a TON address, not a slug; with a valid address the endpoint
still times out to 504 (write path down).

Reward payout binding (source, `evaafi/sdk src/rewards/RewardUser.ts`):

```ts
static rewardUserConfigToCell(config) {
  return beginCell()
    .storeAddress(config.userAddress)   // owner embedded in the contract's own data
    .storeCoins(0)
    .storeRef(beginCell().storeAddress(rewardMasterAddress) /* assetId, publicKey */)
}
claimMessageToCell(claimAmount) {
  return beginCell().storeAddress(this.address).storeCoins(claimAmount).endCell();
}
signClaimMessage(claimBody, privateKey) { /* op 32b | queryId 64b | ed25519 sig | ref(claimBody) */ }
```

The claim body carries the user-contract address and the amount, signed by the reward signer;
the payout target is the contract's stored `userAddress`. A signed cell cannot be redirected.
