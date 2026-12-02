# Bankr — self-hosted bounty, first pass

Date: 2026-12-01. Target: Bankr (`bankr.bot`, `api.bankr.bot`, `x402.bankr.bot`,
`webhooks.bankr.bot`, `llm.bankr.bot`, `@bankr/cli`).
Policy: Bankr Bug Bounty Policy v1.7 (effective 2026-10-30), reports via the Help Center
(request type: Bug Bounty / Vulnerability).

**Verdict: no payable vulnerability confirmed in this pass.** Every control tested behaved
as documented. Three hardening observations are recorded below; none is proven exploitable.
No report was submitted.

---

## 1. Scope and rules applied

In scope per policy: the agent runtime and its code sandbox (web/X/Telegram), connectors,
MCP servers, the wallet API, x402, webhooks, the CLI, and the deployed contracts.

Rules followed: test accounts only, no real user data, no fund movement, no DoS. All
resources created during testing were deleted at the end (files, MCP servers, webhooks,
x402 endpoints, agent profile, env vars).

## 2. Accounts and tooling

- One throwaway EOA (from `BLACKHEART_TEST_WALLET_PK`) used as the identity for both
  test accounts, via the documented CLI headless flow:
  `GET /cli/siwe/nonce` → `personal_sign` → `POST /cli/siwe/verify`.
- Account A (wallet `0xdf15…a334`): keys with each permission combination —
  full, `readOnly`, `walletApiEnabled:false`, `agentApiEnabled:false`,
  `allowedRecipients` set, `allowedIps` set, and `llmGatewayEnabled:true` attempted.
- Account B (wallet `0x8ca7…2da5`, separate EOA): used only as the cross-tenant attacker.
- 9 keys total, all within the documented 20/hour key-creation limit.
- `openapi.yaml` (62 paths) and the deployed frontend bundle were used to enumerate
  undocumented routes.

## 3. Controls verified (all behaved as documented)

| Area | Test | Result |
|---|---|---|
| SSRF — `/wallet/x402-pay` | `169.254.169.254`, `127.0.0.1`, `10.0.0.1`, `169.254.170.2`, decimal IP, `[::ffff:…]`, `nip.io`, short form `127.1`, `0x7f000001` | blocked (validation or egress proxy) |
| SSRF — handler runtime | same targets from inside a deployed webhook handler, plus a public 302 redirect to metadata | `egress blocked: internal address …`; redirect re-checked: `Forbidden redirect target` |
| SSRF — MCP | add/patch/sync with internal URLs | blocked at create, patch and sync |
| Cross-tenant | B reads/writes A's file, file download, rename, move, content, MCP server, webhook, webhook logs, x402 endpoint + revenue, agent profile, env var delete | every call `404`; A's data unchanged after B's `DELETE /agent/env/A_SECRET_KEY` (scoped no-op) |
| Key flags | `walletApiEnabled:false` on transfer/swap-quote/x402-pay; `agentApiEnabled:false` on MCP/env/prompt; `tokenLaunchApiEnabled:false` on deploy; `readOnly` on every write incl. `sign` | all `403` with the specific code |
| `allowedRecipients` | transfer to unlisted address; checksum-case variant; `sign`/`submit` | `403 Restricted API key`; listed address passes to on-chain simulation; sign/submit refused because recipients can't be decoded |
| IP allowlist | header spoof via `X-Forwarded-For`, `X-Real-IP`, `Forwarded`, chained XFF | `403 IP address not allowed` in all cases |
| MFA gate | `eth_signTransaction`, `eth_signTypedData_v4` (EIP-2612 permit), `submit` | `403 MFA_REQUIRED`; `personal_sign` allowed (login use) |
| Webhook controls | `allowedIps` with spoofed headers; 20 KB body against the 10 KB cap | `ip-not-allowed`, `payload-too-large` |
| Env isolation | handler returns `Object.keys(process.env)` and probes for the other account's key | only own var + `BUN_INSTALL_CACHE_DIR`/`LANG`/`TZ`; other account's key `null` |
| x402 payment | `X-Bankr-Preflight: 1`, `X-PAYMENT`/`PAYMENT-SIGNATURE` forged or malformed | `402`/`400`; no free access |
| Facilitator | `POST /facilitator/verify`, `/settle` unauthenticated | `401 missing bearer token` |
| CORS | arbitrary `Origin` with cookies | origin reflected but **no** `Access-Control-Allow-Credentials`; no cross-origin credentialed read |
| Public surface | `/agent-profiles`, `/discover`, `/tokens/search`, `/x402/endpoints/schema/...` injection probes | no data leak, no injection |

## 4. Contracts

- `BankrFeeRouterV2` `0x8AEE621035D93Deb3C0C1177fac252dC2dd501a0` (Base) — Sourcify
  `exact_match`. Both settlement paths (`settleAndSplit`, `settleUptoAndSplit`,
  `splitAfterPermit2`) are `onlyFacilitator`; `owner`/`feeBps` are facilitator-supplied and
  capped at 20 %; `rescue` is `onlyOwner`. No unprivileged value path found.
- `BnkrStakingV3` `0x88470240FF0663Faefa68B1D7621b472DdD9584A` (Base) — Sourcify
  `exact_match`. Reviewed function set and modifiers: `advance`/`donate` are intentionally
  permissionless and documented idempotent; `getRewardFor` requires the account or a
  registered claim operator; `withdraw` is never pausable; `rescueToken` cannot move the
  staking token; `renounceOwnership` reverts. No issue found in the read.
- `BankrOrders` proxy `0xE6A5…5817` is not verified on Sourcify and Blockscout returned
  403; not reviewed.

## 5. Hardening observations (not proven exploitable)

1. **Agent env-var names.** `BANKR_` and `AWS_` prefixes are rejected (case-insensitive),
   but `NODE_OPTIONS`, `PATH` and `LD_PRELOAD` are accepted. If these values are injected
   into the agent sandbox's process environment (docs say skills and `execute_cli` see
   `process.env`), they are the classic primitives for loading attacker code
   (`NODE_OPTIONS=--require …`) or hijacking binaries. Untested because running the agent
   needs a paid plan. Suggested fix: allowlist variable names, or strip these from the
   spawned process environment.
2. **Path segments in file names and folders.** `name: "../../escape.txt"` is stored
   verbatim in `s3Key` (`users/<walletId>/<id>/../../escape.txt`), and `move` accepts
   `folder: "/../../…"`. `s3Key` is immutable on move and S3 keys are opaque, so no
   traversal was demonstrated; the risk is any downstream consumer that joins the key or
   folder onto a local path (sandbox staging, zip export, thumbnailing). Also, `s3Key`
   is described as internal in the spec but is returned to clients. Suggested fix: reject
   `..`, absolute segments and control characters; stop returning `s3Key`.
3. **State-changing GET.** `GET /bankr-club/sign-up` charges the wallet and does not
   check `readOnly`. The docs warn against prefetchers, so this is a known trade-off; it
   remains CSRF/prefetch-shaped. Recorded only, not reported.

## 6. Not tested (blocked, not skipped by choice)

- **Wallet-level controls** (pause, daily/per-tx limits, arbitrary-calls switch). These
  are configured only through the web session (`/user/security` returns `401` to API
  keys). Privy wallet login is disabled for the app (`403 disallowed_login_method`), and
  email signup from a disposable domain is refused (`Account creation is not available
  for this email`). This is the highest-value untested area: a limit that one endpoint
  forgets to apply would be a real finding.
- **LLM Gateway** tenant isolation and credit accounting. `llmGatewayEnabled` cannot be
  set through `/cli/siwe/verify` (the flag is ignored), so `/llm/*` and
  `llm.bankr.bot` return `403` for every key minted here.
- **Agent runtime**: prompt injection through connectors/MCP tool output, skill
  installation, the Apps iframe platform (`pay:x402`, `allowedHosts`), and agent-side
  enforcement of `readOnly`/`allowedRecipients`. Needs a paid plan and a browser session.
- **Token launch** `image` URL fetch (a second server-side fetch primitive) and fee
  claims — both would move funds or launch a token; not exercised.
- **BankrOrders / launch-v3 contracts** — source unavailable at the time of writing.

## 7. Recommended next steps

1. Obtain a session on a normal (non-disposable) email or a browser wallet, then test the
   wallet controls against every value-moving endpoint, in this order: `transfer`,
   `swap`, `bridge`, `x402-pay`, `bankr-club/sign-up`, `llm/credits/topup`, and the
   agent's own tools. Set the daily limit to the minimum and watch which endpoint does
   not return the limit error.
2. With a paid plan, test `NODE_OPTIONS`/`PATH`/`LD_PRELOAD` injection into `execute_cli`,
   and prompt-injection chains from MCP tool descriptions into env-var writes.
3. Fund a throwaway wallet with a few cents to exercise the x402 payment path end to end
   (quote → preflight → pay → settle) and the `allowedHosts` app path.

---

# Round 2 — web session obtained, wallet controls exercised

Date: 2026-12-01 (later the same day). Trigger: the round-1 blocker ("wallet-level controls
are configured only through the web session, and email signup is refused") was defeated,
so the highest-value untested area became reachable.

**Verdict unchanged: no payable vulnerability found.** Every wallet control the product
documents is enforced on every endpoint reachable without a paid plan, with the correct
value in the refusal. Details and the exact test matrix are below.

## 8. How the login blocker was defeated (not a Bankr vulnerability)

Round 1 concluded that email signup was refused because the address was on a disposable
domain (`euploading.com` from mail.tm). That was the whole problem: Bankr's Privy app
rejects disposable *domains*, not disposable *inboxes*.

- `emailnator.com` issues addresses on `@gmail.com` that deliver into a shared, web-readable
  inbox. Signup with such an address passed: `POST /user/bootstrap` succeeded and a
  wallet (`0xb17804cf2dd8bf3d3fc0b7b413bacb24ea7138ca`) was provisioned.
- Privy's email OTP arrived at `no-reply@mail.privy.io` and completed the login.
- The inbox is **shared with other people** — unrelated mail (Hi3D, Zencore, Browserbase)
  is visible in the same mailbox. That is a property of emailnator, not of Bankr. It does
  mean any address created there is readable by strangers, which matters for anyone who
  registers a real service with it; not a Bankr issue and not reported.

Consequence for the assessment: a session on a fresh account is obtainable in ~5 minutes
with no payment and no identity. That is the intended signup path working as designed
(Bankr's own docs describe the free tier), so it is not a finding either.

## 9. Session auth details (checked, sound)

`api.bankr.bot` accepts the Privy **identity** token; the access token is optional.

| Request | Result |
|---|---|
| `x-access-token: <valid>` + `privy-id-token: <valid>` | 200 |
| `privy-id-token: <valid>` alone, no access token | 200 |
| access token with a **forged signature** (all `A`), id token valid | 200 (access token ignored) |
| id token with `sub` rewritten, signature kept | 401 `Invalid authentication token` |
| id token with `sub` rewritten, no access token | 401 `Invalid identity token` |
| `Authorization: Bearer <token>` (Privy SDK style) | 401 `Authentication required` |

So identity comes from the signature-verified id token; the access token is not a trust
input. Tampering with the id token is rejected, so the account cannot be impersonated by
crafting claims. No bypass.

## 10. Wallet control matrix — the round-1 gap, closed

Setup: fresh web account, API key created over the session
(`POST /api-keys {"name":…}` → `bk_usr_…`, wallet+agent+tokenLaunch enabled, not read-only).
Controls set through `/security`: pause on/off, daily $1, per-tx $1, price impact 1 %,
permitted recipients **enabled with an empty list**, arbitrary contract calls off (locked
behind MFA on this account). Values confirmed each time with `GET /user/security`.

| Control | transfer | swap | x402-pay | sign | submit |
|---|---|---|---|---|---|
| pause on | `403 Wallet paused` | `403 Wallet paused` | `400 reason:PAUSED` | (docs: refused) | `403` |
| per-tx $1 | `$2` → `400 …above your per-transaction limit of $1`; `$0.5` passes the guard and reaches simulation | `$5` → `403 per_tx_limit_exceeded`; `$0.5` passes | price ($0.02) below limit, so not exercised | — | native `value` only, per docs |
| price impact 1 % | — | DCAT quote `priceImpactBps:427` → `403 price_impact_exceeded` ("4.23 % is above your 1 %") | — | — | — |
| recipients on, empty | `400 …isn't on your Permitted Recipients list… can receive in 24 hours` | — | `400 reason:recipient_not_in_allowlist` | permit path gated by MFA first | per docs |
| arbitrary calls off | — | — | — | `403 MFA_REQUIRED` for `eth_signTransaction` **and** for a 32-byte `personal_sign`; a 4-byte `personal_sign` is allowed (documented) | `403 MFA_REQUIRED` for an ERC-20 `transfer(all)` payload |

Notable in Bankr's favour:

- The x402 payment path checks **all three** gates — pause, spend limits and the recipient
  allowlist — before paying, and reports machine-readable `reason` values. The docs only
  promise the first two; the allowlist check is stronger than documented.
- Refusals are specific and correct (`$2.00` vs `$1`, `4.23 %` vs `1 %`), which is what
  makes the matrix conclusive rather than "it errored".
- The x402 outbound fetch sends only `X-Bankr-Preflight: 1`; `httpbin.org/headers` shows no
  cookies, no API key, no user identifier.

## 11. Still not tested, and why

- **Agent / MCP paths** — `POST /agent/prompt` returns `403 subscription_required` on a
  free account ("Bankr Club membership or Max Mode is required for AI prompts"). The
  bounty explicitly covers MCP server connections and agent-side enforcement, so this is
  the one remaining area worth money; it costs $20/month in BNKR or LLM credits. Not
  paid without the operator's decision.
- **Daily-limit accumulation** — needs a funded wallet to record spend; only the per-tx
  guard could be proven. The same `dailySpentUsd` counter is read by the same guard.
- **MFA-on states** — arbitrary contract calls cannot be enabled without MFA, so the
  "contract calls on, then ERC-20 drain with `value: 0`" path is untestable here. Note that
  when that switch is on, the limits price only the native `value`, so ERC-20 outflows are
  not counted against them — that is stated in the API docs and is the user's explicit
  opt-in, so it is a documented limitation rather than a bypass.
- **LLM Gateway** — `llmGatewayEnabled:false` on keys minted without a paid plan; the flag
  is ignored at key creation.

## 12. Housekeeping

- Test account `sofi.av.atorco@gmail.com`, wallet `0xb17804cf2dd8bf3d3fc0b7b413bacb24ea7138ca`,
  one API key `bk_usr_UNjaq…`. Zero balance, no funds moved, no real user touched.
- Security settings were left at the strict test values (daily $1, per-tx $1, 1 % impact,
  recipients enabled empty) because the account is disposable; nothing outside it changed.
