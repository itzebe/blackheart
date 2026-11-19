# MISSION 01 — Atlassian MCP Server (`mcp.atlassian.com`)

**Date:** 2026-11-19 · **Program:** Bugcrowd — Atlassian · **Target:** `https://mcp.atlassian.com`
**Status:** scope verified · passive recon complete · **no confirmed vulnerability**

---

## 1. Verdict, stated first

**No payable finding was confirmed in this mission.** Three hypotheses are live and
ranked below, each with the exact test that would settle it. Nothing here is
dressed as a finding.

What *was* produced that has lasting value: BLACKHEART now has an **MCP-server
attack class** it did not have before — two executable vulnerable/guarded models
(audience/tenant confusion and CORS credential leak), three accepted classes
recorded honestly as prose-only, a skill, an agent, and tests. That is a
permanent capability, not a one-off.

| Lead | Class | Status |
|---|---|---|
| L1 — legacy `/v1` and current `/v2` verification paths coexist | audience confusion | **HYPOTHESIS** (needs 2 owned tenants + tokens) |
| L2 — `/v1` has no RFC 9728 metadata; its issuer advertises no `scopes_supported` | scope/audience overreach | **HYPOTHESIS** (needs a token) |
| L3 — reflected `Origin` + `allow-credentials: true` on `/v2/mcp` | CORS credential leak | **REFUTED** (see §5) |

---

## 2. Authorization (gate passed)

Verified from the official program page, not a tracker or a tweet.

- **URL:** `https://bugcrowd.com/engagements/atlassian` — HTTP 200, program **In progress**.
- **Asset (verbatim):** under **Targets → "Rovo, Rovo Dev and other AI Features"** →
  `Atlassian MCP Server` — `https://mcp.atlassian.com`.
- **Rewards for that tier:** P1 $12,000 · P2 $6,000 · P3 $325 · P4 $250.
- **Safe harbor:** yes.

Constraints that shaped every action taken:

- **Automated scanners are strictly prohibited** — so no scanning was performed.
- **DoS on cloud is out of scope** — no load, no flooding, no fuzzing.
- **Customer instances are out of scope; test only your own** — no customer data was
  touched, and no credential was ever presented.
- **No pivoting / post-exploitation.**
- AI-tier exclusions: **trivial jailbreaks, multi-turn attacks, supply chain, GraphQL**.

Evidence: `evidence/scope-verification.txt`.

**What I did *not* have:** an Atlassian tenant, an OAuth client, or a token. Every
test that needs one is stated as unrun rather than assumed.

---

## 3. What was actually tested (all read-only, single requests)

No attack traffic. Each request below is a plain `GET`/`OPTIONS` with no
credentials, no payload, no repetition — the opposite of a scanner.

```
GET  /v1/mcp                        -> 401  Bearer realm="OAuth"            (legacy challenge)
GET  /v2/mcp                        -> 401  Bearer resource_metadata="..."  (RFC 9728)
GET  /                              -> 404
GET  /v1/register                   -> 405  Method not allowed
GET  /.well-known/oauth-authorization-server       -> 200  issuer = https://mcp.atlassian.com
GET  /.well-known/oauth-protected-resource/v1/mcp  -> 404  (absent)
GET  /.well-known/oauth-protected-resource/v2/mcp  -> 200  resource = .../v2/mcp,
                                                          authorization_servers =
                                                          [https://auth.atlassian.com/VCeDsk8ZHncYF1g234fKtc4lNipbBhu3]
OPTIONS /v2/mcp  (Origin: https://evil.example)    -> 204  allow-origin: * ,
                                                          allow-credentials: false
```

Evidence: `evidence/protocol-recon.txt` (+ `SHA256SUMS.txt`).

### The architectural fact worth the most

The host `mcp.atlassian.com` serves **two different authorization stories at once**:

- the **legacy** `/v1` resource uses the old `realm="OAuth"` challenge, has **no**
  RFC 9728 protected-resource document (404), and is issued by
  `issuer = https://mcp.atlassian.com` — whose metadata advertises **no
  `scopes_supported` at all**;
- the **current** `/v2` resource uses RFC 9728 and names a **tenant-specific**
  authorization server on a **different host**
  (`auth.atlassian.com/VCeDsk8…`).

Atlassian's own migration doc says v2 "is a separate OAuth resource, so v1
credentials do NOT carry over". Two resource identities, two issuer identities,
one host. That is precisely the shape in which audience confusion appears — and
precisely what `blackheart`'s new `mcp-audience` model encodes.

It is **not** a finding. It is the reason to test, and the test is named below.

---

## 4. Ranked hypotheses and the test that settles each

### L1 — A token minted for `/v1` is accepted by `/v2` (or crosses tenants) — *most promising*

**Why it is plausible.** v1 and v2 are separate OAuth resources; the v2 resource
document binds tokens to `https://mcp.atlassian.com/v2/mcp`. If the verifier on
either path checks signature and expiry but not `aud`, a token from one resource
works on the other. The same class, one level down, is tenant confusion: a token
consented for cloudId A used against cloudId B.

**Test (in scope, uses only my own resources).**
1. Create **two** own sites: `bugbounty-test-<name>.atlassian.net` and a second one.
2. Complete OAuth on **v1** for site A; keep the access token.
3. Present that token to **`/v2/mcp`** with site A's `cloudId`, then with site
   **B's** `cloudId`. Call `atlassianUserInfo` / `getAccessibleAtlassianResources`.
4. A response containing site B's data, or a v2 tool succeeding with a v1 token,
   is the finding. Decode the JWT and compare `aud` against the resource that
   accepted it.

**What would make it a real finding:** a response body from the wrong tenant, or a
token accepted by a resource its `aud` does not name. **What would kill it:** a 401
on the cross-presentation — which is the expected, correct behaviour.

### L2 — The legacy path does not enforce scopes — *secondary*

The v1 authorization-server document advertises **no `scopes_supported`**, and v1
has no protected-resource document. If the legacy path never binds scopes, a
narrowly-consented token may reach tools beyond its consent.

**Test.** On an own site, consent with a **single** read scope, then call a
**write** tool (`executeWrite`) through `/v1/mcp`. Success on a write with only a
read scope is the finding. Also confirm whether `/v1` still works at all for a
fresh client — Atlassian states v1 is retired on **2027-03-01** and v2 tools begin
to be exposed automatically.

**Caveat.** v1 may simply be a thin front for v2; if it forwards the token to the
same verifier, L1 and L2 collapse into one.

### L3 — CORS credential leak — **REFUTED, do not report**

Observed: `GET /v2/mcp` reflects any `Origin` (including `null`) **and** sends
`Access-Control-Allow-Credentials: true`.

That combination is *normally* the bug. Here it is not, for two independent
reasons found in the same session:

1. **The preflight says the opposite.** `OPTIONS /v2/mcp` returns
   `Access-Control-Allow-Credentials: false`. A browser honours the preflight for a
   credentialed cross-origin `POST`, so the credentialed read is never granted.
2. **There is no cookie authentication to ride.** No `Set-Cookie` is ever issued;
   the resource authenticates with `Authorization: Bearer`, which a browser does
   **not** attach to a cross-origin request on its own. Without an ambient
   credential, a reflected origin grants a page nothing it could not already fetch.

Reporting this would be exactly the "reflected Origin without impact" report that
these programs reject. It is recorded as a **refuted** lead so no one re-runs it.

---

## 5. Why this mission stopped where it did

- **No tenant, no client, no token.** L1 and L2 both require an authenticated
  cross-presentation on owned sites. Creating those is legitimate and in scope, but
  it needs an Atlassian account and a `@bugcrowdninja.com` identity, which this
  environment does not have. I did not simulate it, and I did not guess the result.
- **Scanners are prohibited**, so the passive metadata read *is* the recon. There is
  no deeper passive layer to exhaust.
- **Pivoting is prohibited**, so one confirmed behaviour would not license probing
  further regardless.

**The honest state:** the surface is mapped, the class is modelled, the decisive
test is written down, and the one lead that looked exploitable was disproved rather
than inflated.

---

## 6. Capability added to BLACKHEART

The repo had **no MCP attack class** (`blackheart/intelligence/mcp.py` is only a
You.com MCP *client* config). It now has one, universal across the engine:

| Piece | File |
|---|---|
| Two executable vulnerable/guarded models | `blackheart/invariants/mcp_targets.py` |
| Registered pairs + differential hypotheses | `blackheart/invariants/registry.py` |
| 5 objective categories + an `mcp` target kind | `blackheart/objectives/__init__.py` |
| Honest ledger: 2 MODELLED, 3 PROSE_ONLY with reasons | `blackheart/invariants/coverage.py` |
| Skill | `skills/mcp-server-attacks/SKILL.md` |
| Agent | `agents/mcp-server-agent.md` |
| Tests (9) | `tests/test_mcp_classes.py` |

`blackheart coverage` now reads **27/30 modelled, 3 prose-only** and names the
prose-only classes instead of claiming full coverage. `blackheart differential` runs
**25/25** pairs, including `mcp-cors` and `mcp-audience`, each breaking the
vulnerable model and holding the guarded twin.

The prose-only three (cross-tenant tool disclosure, scope overreach, consent
bypass) are the classes L1/L2 belong to. They are reported as gaps precisely
because a model would be theatre without a live tenant — the ledger says so rather
than counting them as coverage.

---

## 7. What to do next, in order

1. Obtain an Atlassian account with a `@bugcrowdninja.com` address; create **two**
   own sites.
2. Run **L1** (v1 token → v2, and cross-tenant `cloudId`). This is the highest-value
   test on this asset and it is fully in scope.
3. If L1 fails, run **L2** (read-scope token → `executeWrite`).
4. Do **not** re-run L3; it is refuted.
5. If either succeeds, record it with `blackheart findings` with evidence and an
   independent verification before submission.

---

*No customer data was accessed. No credential was presented or validated. No
automated scanner was used. No denial-of-service, no pivoting, no multi-turn
attack. Every request in this mission is listed in §3 and is reproducible from
`evidence/`.*
