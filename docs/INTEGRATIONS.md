# External capability integrations

BLACKHEART is the primary product. This document records capabilities that were
selectively integrated from an external repository, with provenance, the reason
each was chosen, and the ones that were deliberately not integrated.

## Source

- **Repository:** `https://github.com/itzebe/Agentic-Bug-Hunter`
- **Upstream:** `https://github.com/awarexone/Agentic-Bug-Hunter`
- **Branch / commit inspected:** `main` @ `8060af0c1b0b6ecc6595ee3261f50aa613038620`
- **Licence:** MIT — Copyright (c) 2026 Claude Bug Bounty Hunter Contributors
- **Version:** `agentic-bug-hunter` 6.0.1

The MIT licence permits reuse with attribution. Attribution for every ported
component is also recorded in the module docstring of the file that carries it.

## What was integrated (and why)

| Capability | BLACKHEART module | Source in Agentic-Bug-Hunter | Why |
|---|---|---|---|
| Deterministic web scope checker | `blackheart/webscope.py` | `bughunter/tools/scope_checker.py` | Per-request, fail-closed allow/deny with anchored wildcard matching, CIDR, public-suffix guard, and URL-trick rejection. BLACKHEART had only engagement-level authorization; this adds request-level enforcement that is auditable. |
| SSRF-safe, no-redirect fetch | `blackheart/safehttp.py` | `bughunter/tools/safe_http.py`, `bughunter/tools/verifiers/base.py` | A hostile target must not be able to 302 a tool into cloud metadata or RFC1918 space. Single-hop, scope-gated before any socket is opened. |
| Deterministic web oracles | `blackheart/webverify/oracles.py` | `bughunter/tools/verifiers/` | Open-redirect, sensitive-file, auth-bypass, IDOR/BOLA, SQLi (error + separated-distribution timing), and OOB (SSRF/XXE/RCE) oracles. These are the false-positive killer: discovery never confirms its own bug. |
| Triage kill-signals + chain table | `blackheart/webverify/triage.py` | `bughunter/tools/validate_core.py`, `skills/triage-validation/SKILL.md` | Encodes "what is NOT a finding" (CORS-without-creds, nuclei info, DNS-only SSRF) and the chain-required classes as deterministic code. |
| Web verification skill | `skills/web-recon-verification/` | `skills/triage-validation/`, `skills/web2-recon/` | The procedure for using the new tooling, expressed in BLACKHEART's skill format. |

### What was adapted, not copied

- The **class surface** was re-shaped to BLACKHEART conventions: dataclasses with
  `to_dict`, a `ScopeDecision`/`VerifyResult` type instead of loose dicts, and CLI
  handlers in `blackheart/cli_web.py` rather than a module-level `main`.
- The **fetcher is injectable**, so the whole oracle library is unit-tested with no
  network (a `FakeFetcher` in tests, a `_TraceFetcher` for offline replay).
- The **offline replay path is scope-gated**, matching the live path — a recorded
  trace is not a licence to act on an out-of-scope URL.
- No `mcp` or `requests` dependency was added; the port uses only the standard
  library, preserving BLACKHEART's zero-runtime-dependency policy.

## What was NOT integrated (and why)

| Capability | Reason |
|---|---|
| `mcp/` servers (bughunter-mcp, hackerone-mcp) | Requires the `mcp` package (not installed) and an MCP client in the host. BLACKHEART has no MCP client and keeps zero runtime dependencies. Deferred, not rejected: the deterministic core it would expose is already available via the `blackheart web` CLI. |
| Browser-driven DOM XSS harness (`dom_xss_harness.py`, Playwright) | Requires headless Chromium/Playwright. The oracle interface is ready (a class can be added to `REGISTRY`), but shipping the dependency is out of scope for this change and would break the zero-dependency policy. |
| Live recon shell scripts (`recon_engine.sh`, `param_discovery.sh`, `bypass_403.sh`, …) | External binaries (ffuf, katana, …) are already modelled in BLACKHEART's `LIVE_TOOLCHAIN`; duplicating wrappers would create a parallel implementation. BLACKHEART keeps tool invocation in its own registry. |
| Interactive validator TTY (`tools/validate.py`) | The deterministic core (`validate_core.py`) was ported; the interactive prompt is not appropriate for an engine that must be callable by CI and agents. |
| Credential-attack / password-spray orchestration | Explicitly out of BLACKHEART's approved scope and requires per-program authorization. Not integrated. |
| Memory schema/migration (`memory/`, `memory_gc.py`) | BLACKHEART already has a typed research-memory system (`blackheart/research/`, `blackheart/evolve/memory.py`). Integrating a second memory model would duplicate it. |

## Security boundaries

- **Scope is enforced before any socket.** `SafeFetcher` and the offline
  `_TraceFetcher` both consult the `WebScopeChecker` first; an out-of-scope URL
  returns a blocked trace and opens nothing.
- **Redirects are never followed**, so a target cannot pivot a request into
  metadata or private address space. `safehttp._blocked_target` additionally
  classifies localhost / metadata / private / loopback / link-local targets.
- **Fail-closed everywhere.** Empty, malformed, ambiguous, or alternate-IP-encoded
  input is OUT OF SCOPE. A public-suffix wildcard raises at construction.
- **Discovery never confirms its own bug.** Confirmation requires a deterministic
  oracle to fire; a missing control request returns 404 and cannot be mistaken for
  a confirmation.
- **No secrets in output.** The sensitive-file oracle masks matched content; the
  scope and verify commands print rules and reasons, never credentials.

## Tests

```
python3 -m pytest tests/test_webscope.py tests/test_webverify.py \
                 tests/test_cli_web.py tests/test_safehttp.py -q
```

The oracle tests use an injected `FakeFetcher`; no network is required. The scope
tests cover wildcard anchoring, exclusions, CIDR, and a battery of malformed /
encoding-trick inputs.
