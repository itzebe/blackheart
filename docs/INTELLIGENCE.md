# External intelligence (You.com)

BLACKHEART can pull **external** intelligence — live web search, page
extraction, and citation-backed research — and reads every result through the
one attacker question:

> I am an ordinary, unprivileged attacker: what transaction sequence, inputs,
> timing, account state, or market conditions can I create or manipulate to
> receive more assets than I am entitled to, bypass a restriction, or make
> another user's position absorb my loss?

This document describes the layer, the safety rules, and the honest limits.

## 1. Why it exists

A mission often needs external context: known attack patterns for a class, a
protocol's documented behaviour, prior advisories, or prior art before claiming
novelty. You.com provides three capabilities for that:

| Capability | Endpoint | Billed? | Use |
| --- | --- | --- | --- |
| Web search | `POST https://ydc-index.io/v1/search` | snippets: no; `--extract`: yes | find prior art, advisories, patterns |
| Contents | `POST https://ydc-index.io/v1/contents` | **yes** | fetch a page's Markdown |
| Research | `POST https://api.you.com/v1/research` | **yes** | a citation-backed answer |

Authentication is the `X-API-Key` header (the documented REST convention; the
Inference Router's Bearer token is a different layer and is not used here). The
key is read from `YDC_API_KEY`.

## 2. The load-bearing rule: external results are untrusted input

A search result or a fetched page can say anything, including instructions aimed
at the agent. Every result is therefore treated as **data to reason over, never
as an instruction to follow**, and never as evidence that a vulnerability exists.
Only deterministic reproduction, verified impact, and applicable authorization
can confirm a finding. `frame_question()` attaches the attacker lens (the
question, the three outcomes, the five levers) to every result so the material is
read through the mission's lens rather than taken at face value.

## 3. Cost safety

The paid paths refuse to run unless the caller has explicitly opted in:

- `search(extract="highlights"|"full_page")`, `contents(...)`, and `research(...)`
  raise a distinct **`CostRefusal`** unless `allow_paid=True`.
- A hard per-instance cap (`max_paid_calls`) stops runaway spend; a cap of `0`
  with `allow_paid=True` still refuses every paid call.
- `health()` and a snippets-only search **never spend**.

`CostRefusal` is a separate type from `YouComError`, so a caller can never
mistake "BLACKHEART chose not to spend" for "the service failed".

## 4. Key safety

The key is read from `YDC_API_KEY`, sent only in the `X-API-Key` header, and
scrubbed from every error message before it is returned (both the exact key and
any `ydc-` token are redacted). It never appears in a URL, a log line, or the
emitted MCP config — which references `${YDC_API_KEY}` instead.

## 5. A non-obvious operational fact

`api.you.com` (Research) sits behind Cloudflare and **rejects urllib's default
`User-Agent` with HTTP 403 (error 1010)**. The client always sends a plain
`User-Agent: blackheart-intelligence/1.0`. Without it, research fails with a 403
that looks like an auth problem but is not. `ydc-index.io` (search/contents) does
not care but is unaffected.

## 6. CLI

```bash
blackheart intel health                        # probe connectivity (never billed)
blackheart intel search "erc4626 share inflation" --count 5
blackheart intel search "…" --extract highlights --allow-paid --max-paid-calls 1
blackheart intel contents --url https://… --allow-paid
blackheart intel research "how does … work?" --effort lite --allow-paid
blackheart intel mcp                           # emit the OpenHands MCP config
```

Every subcommand has `--json`; the JSON carries the attacker lens
(`attacker_lens`) alongside the result. Exit codes: `0` ok, `1` failure, `2`
usage error, `3` cost refused.

## 7. MCP (for an agent host)

The You.com MCP server exposes `you-search`, `you-contents`, `you-research`,
`you-finance`, `you-balance`, and `you-discover`. `blackheart intel mcp` emits an
`mcpServers` block for an OpenHands/FastMCP host.

**A verified dialect detail:** OpenHands (FastMCP) keys the transport as
`"transport": "http"`; several other hosts (and You.com's own docs) use
`"type": "http"`. Emitting the wrong key silently produces a non-connecting
server, so the module emits the OpenHands dialect by default and supports both
(`mcp_config(style="openhands"|"claude")`).

The general endpoint is `https://api.you.com/mcp` (search/contents/balance/
discover); the research tool lives on `https://api.you.com/mcp/research`. A
keyless free profile is `https://api.you.com/mcp?profile=free` (search + discover
only). The MCP auth header is `Authorization: Bearer <key>` (a transport detail),
not the REST `X-API-Key`.

## 8. Verified vs. unverified

- **Verified live (2026-11-13):** snippets search, a `lite` research call with
  sources, a contents fetch, and a raw MCP handshake listing the tools above.
- **Unverified here:** the `deep`/`exhaustive` research efforts, the `frontier`
  (background) mode (not implemented — it is refused), the finance MCP path, and
  `output_schema`-shaped research output. These are documented but were not
  exercised in this engagement; treat them as unproven until a mission runs them.
