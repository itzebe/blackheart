# Web application probing and scanning

BLACKHEART's web layer turns a static web lead into a reproducible observation,
and gives that observation a finding record the same gate accepts for a contract.
It adds no new search engine: every step is a bounded request through the central
authorization gate, or a real tool whose own output is parsed.

- `blackheart web-probe` — read-only probe families, plus the opted-in active ones
- `blackheart web-crawl` — a bounded same-origin crawl (endpoints and parameters)
- `blackheart web-scan` — crawl, then drive httpx/nuclei/dalfox/katana/... on it
- `blackheart web-congruence` — the gate must not depend on how a request is
  spelled (path/method/rewrite-header variants, two-identity object reads); see
  `docs/WEB_CONGRUENCE.md`
- `blackheart scan PATH` — the static web rule packs (60 rules, eight languages)

A probe result, a tool finding and a rule flag are **leads**, never findings.
A lead becomes a finding only through evidence, an independent review and the
program's own policy (`blackheart bounty gate`).

## Authorization, always

Every request passes `blackheart.authz.assert_authorized` before it is sent:

- the asset must be `AUTHORIZED` (not `UNKNOWN`, `OUT_OF_SCOPE` or `EXCLUDED`);
- every program check the record carries must have passed (active program, safe
  harbor, PoC policy, eligibility, payout feasibility, cost);
- a private or loopback destination is refused unless `--allow-private` is set,
  which exists for a local fixture and never for a live target. The guard reads
  the host as written: a public name that resolves to a private address is not
  resolved by the guard, so an operator pointing at a redirector still needs
  `--allow-private` judgement.

A same-origin path derived from the authorized base (a crawled link, `/.git/config`,
an object URL) is covered by that base, exactly as the crawler already treats it.
A URL on **another origin** must be authorized in its own right. The probe
reports the refusal and sends nothing.

Requests are paced through `blackheart.noise` when `--noise-profile` is set
(`quiet` / `balanced` / `aggressive`), so a live target is not hammered. The
governor is the enforcement of the "no denial of service" rule.

## Read-only probes

`blackheart web-probe URL --authorization RECORD` runs six families by default
(the five behavioural probes plus the exposed-file sweep) and two more on
request:

| family | `--probe` | what it observes |
| --- | --- | --- |
| reflected XSS | `xss` | a marker payload echoed verbatim |
| open redirect | `redirect` | a `30x` `Location` to an external host |
| CORS with credentials | `cors` | the request `Origin` reflected beside `Allow-Credentials: true` |
| SQL injection | `sqli` | a database error, then a true/false predicate differential |
| SSRF | `ssrf` | a metadata signature, or a hit on the operator's collaborator |
| exposed files | `files` | `/.git/config`, `/.env`, `/.svn/entries`, `/.DS_Store`, `/.aws/credentials`, `/.ssh/id_rsa`, `/server-status`, `/actuator/env`, `/phpinfo.php`, `/backup.sql` — each confirmed by its own content signature |
| host header injection | `host-header` | a forged `Host` / `X-Forwarded-Host` reflected in the body or a header |
| CSRF protection | `csrf` | a `POST` form with no anti-CSRF field and a cookie with no `SameSite` |

Two rules keep a probe honest. A `200` is never a disclosure: `exposed-files`
requires the file's own signature, because a single-page app answers `200` for
every path. And a family that observes nothing returns a negative result with
the status it saw, so a clean run is a recorded observation rather than silence.

A third rule, learned on live programs: **a refusal is not a negative.** A WAF or
edge answering `403`/`429`/`503` with a mitigation signature (`x-vercel-mitigated`,
`error code: 1010`, `Attention Required`, `cf-mitigated`, a challenge page) means
that request proved nothing, so the result is marked `blocked` and the CLI prints
`BLOCK` rather than `clean`. The distinction between a *per-path* rule and a
*client* wall is decided by evidence, not by guesswork: after two consecutive
mitigation refusals the prober asks the base URL once, and only if the base is
refused too is the run a wall — then it stops instead of hammering the site. A
Cloudflare rule on `/.git/config` while the homepage still answers `200` is one
refused request (Route4Me, 2026-12-29), and the rest of the probes still run.

That `BLOCK` label has to survive into the machine-readable answer, or the
distinction is cosmetic. A blocked result triages as `BLOCKED`, never `REFUTED`:
on spectrocoin.com (2026-12-31) the WAF answered every probe, and the triage
reported eight `REFUTED` verdicts over requests that never reached the
application — a clean target manufactured out of a wall. `web-probe` also exits
`2` when nothing concluded and at least one probe was refused, so a run that
proved nothing cannot read as a clean one in CI either.

The client also identifies itself: `User-Agent: blackheart-security-research/1.1
(authorized bug-bounty testing)`. urllib's default is on the banned-agent lists,
and Cloudflare answers it with `error code: 1010` — every probe then reads as a
clean negative on a host that never saw the request. `--header` overrides it when
a program asks for a specific label. A challenge is never defeated by spoofing a
browser: a `BLOCK` is reported, and the operator decides whether to ask the
program.

The client asks for `Accept-Encoding: identity` and decodes `gzip`/`deflate`
anyway, because a CDN may compress a response the client never asked to have
compressed. Measured on jumpseller.com: CloudFront sent 73 KB of HTML as 14 KB of
gzip, the client read it as text, and the crawl found zero links on a page with a
hundred and six of them. A body left compressed is not a page, and every
signature, reflection and SQL-error check run against it is a false negative
invented by the client rather than found in the target.

`--header NAME:VALUE` (repeatable) supplies a session cookie or API token, so an
authenticated surface can be probed without a login flow.

### A marker that came from the request is not evidence about the response

The sharpest false positive in this layer is a detector matching bytes the probe
itself sent. A page that echoes its own query satisfies any body grep, and modern
frameworks echo constantly: a Next.js page writes the request into `og:url` and
`__NEXT_DATA__`, so `?q=http://169.254.169.254/latest/meta-data/` appeared in the
body and the SSRF probe reported *"response contains cloud-metadata content"* with
the host as its evidence — measured on `spectrocoin.com` on 2026-12-31, where the
body held no metadata field at all.

One primitive now serves every family (`_echo_free`): the values the probe sent
are stripped from the response — raw, percent-encoded, `+`-encoded, JSON-escaped
and HTML-escaped, longest first so a short prefix cannot defeat a longer payload —
before any signature is searched. Four detectors were matching the echo:

- **SSRF** listed the metadata *host* as a signature. A signature is now content
  only a metadata service returns (`ami-id`, `instance-id`,
  `security-credentials`, `computemetadata`, `root:x:0:0`).
- **SQL injection** compared the two arms' bodies directly, and the arms carry
  different payloads, so any reflecting page differed by construction. The arms
  are compared after their own payloads are stripped.
- **Host header** called a reflected host a finding. Reflection is the
  *mechanism*; impact needs a shared cache that may store the poisoned answer, so
  the response must be `Cache-Control: public`/`s-maxage` or carry `X-Cache` /
  `CF-Cache-Status` / `Surrogate-Control`, else the result is a lead and says so.
- **CSRF** called a token-less `POST` form a finding on a page that sets no
  session cookie, which is exactly what programs exclude ("CSRF on forms that
  require no authentication"). No cookie means no session to ride, so it is
  recorded as an observation, not a bug.

Two soundness gaps of the same shape were closed beside them. **Reflection is not
execution**: the XSS probe now requires the payload to land in markup a browser
parses — a JSON or plain-text content type is data, and a `<script>`, `<style>` or
comment body is text, so neither is a finding. And **a substring is not a
destination**: the open-redirect probe parses `Location` and requires it to name
the attacker's host, because `https://site/login?next=https://evil.example/` is a
redirect the site still controls.

Acceptance bar: `tests/test_web_probe.py` (one reflecting fixture per family, each
REFUTED, beside a positive control that must still fire). Six of those nine tests
fail against the pre-fix detectors, which is what makes them worth having.

## Active probes

The classes a web program pays most for are not a plain GET. They are a separate,
explicitly opted-in path (`--active`), and every one of them is bounded:

- `--post-url URL --field NAME --display-url URL` — **stored XSS**. Submit the
  payload once to the form, then read the page that renders it. The submission is
  the only state-changing request the package makes, and it writes one field the
  operator names.
- `--object-url URL --marker STRING [--other-header NAME:VALUE]` — **BOLA /
  missing authentication**. Read the object as its owner, then as a second
  identity (or with no headers at all). The marker is what proves the response is
  that object; without it the probe draws no conclusion, because a shared public
  page looks identical.
- `--graphql-url URL` — **introspection**. One query; a schema that answers it is
  a disclosure lead.

A probe that would need an input the operator did not supply is not run, and
`--active` with no inputs is a usage error rather than a silent no-op.

## The crawl and the tools

`blackheart web-crawl` follows same-origin links and forms to `--max-depth`
(default 2) and `--max-pages` (default 20), records the query parameters each page
carries, and reads the API paths a JS bundle calls. `--runtime` adds Playwright
capture when it is installed; without it the crawl is static and says so.

`blackheart web-scan` hands that surface to the tools:

| tool | what it is driven on | needs |
| --- | --- | --- |
| `httpx` | every discovered URL | the binary |
| `nuclei` | the base URL (templates) | the binary |
| `dalfox` | each URL that carries a parameter | the binary |
| `sqlmap` | each URL that carries a parameter | the binary |
| `katana` | the base URL (its own crawl) | the binary |
| `wafw00f` | the base URL | the binary |
| `arjun` | every discovered URL (parameter discovery) | the binary |
| `ffuf` / `gobuster` | the base URL with `FUZZ` / directory mode | `--wordlist` |
| `gitleaks` | a local path | the binary |

Each adapter parses the tool's own machine-readable output, keeps the raw line as
evidence, and records a missing binary, a timeout or a non-zero exit as it
happened. A tool that needs a wordlist and did not get one is **skipped with its
reason**, never run with a guessed list. Every run is stored in the evidence
store by the CLI.

## From lead to finding record

`blackheart web-probe --record` writes each observed lead into the findings
repository with:

- the objective category and CWE of the class;
- the evidence id the observation was stored under (a lead without evidence is
  refused rather than recorded);
- the triage verdict of the six pre-report questions — a mechanism with no victim
  path is `INFORMATIONAL`, a lead with one is `UNCONFIRMED`;
- a **web service truth** record: `kind: web`, `status: WEB_SERVICE_VERIFIED`,
  the URL, the request method, the observed response status, a SHA-256 of the
  response body, the observation time and the evidence id.

That truth record is the web analogue of a deployment binding. A web target has
no runtime bytecode to bind, so the live observation is the binding: it lets a
web finding reach the same confirmation and bounty gate a contract finding does.
It is narrow on purpose — it proves the service answered *this* reproduction, not
that the service is vulnerable. `FindingRecord.confirm()` still refuses without
evidence and an independent review, and the bounty gate still decides eligibility
from the program's own policy.

`validate_target_truth` dispatches on the record's `kind`, so a web record is
never accepted as a contract binding and a contract record is never accepted as a
web one.

## Reproduction: a second implementation and a control

A probe observes once. `web-probe --reproduce --control URL` binds that
observation to a re-run and a control, which is the web form of the differential
the EVM path already runs:

```
blackheart web-probe https://app.example/search?q=1 \
    --authorization authorization.json --probe xss \
    --reproduce --control https://hardened.example/search?q=1 \
    --engine chromium --record
```

The same request (path, query and payload) is re-issued through a second HTTP
implementation — `http.client` (`--engine raw`, the default) or `curl` in its own
process (`--engine curl`) — and the signal is re-derived from that **new**
exchange, never copied from the probe's own boolean. The identical request is
then sent to the control origin, which must not show the signal.

| verdict | meaning |
|---|---|
| `REPRODUCED` | the target shows the signal, the control does not |
| `VERIFIED` | the same, run by a **browser** (a distinct semantics family) |
| `CONTROL_ALSO_VULNERABLE` | both show it; the comparison proves nothing |
| `NOT_REPRODUCED` | the second implementation did not see it |
| `UNCONTROLLED` | it reproduced, but no control was supplied |
| `NOT_APPLICABLE` | the browser cannot judge this family |
| `UNAVAILABLE` | the engine is missing or the transport failed |
| `BLOCKED` | the gate refused the target or the control before any request |

The ceiling is stated, not implied. Two HTTP clients are one semantics family
(`http-client`), so their agreement is `REPRODUCED` — never
`INDEPENDENTLY_VERIFIED`. `--engine chromium` observes the **rendered DOM**
(`browser-dom`): a page whose payload the browser parses into an element is a
real injection, while an escaped page keeps `&lt;svg` as text and is
`NOT_REPRODUCED`. That is the only path that can record a distinct family, and a
missing browser is `UNAVAILABLE` with the reason — never a silent downgrade.

The record carries the reproduction inside its web service truth record
(`reproduction`: engine, family, control, both signals, body hash, verdict),
sets `execution_result=REPRODUCED` and `verification_result` to the verdict, and
**still refuses** `confirm()`: a reproduction is not a confirmation, and the
independent review remains the gate.

## Static web rules

`blackheart scan PATH` carries 60 web rules across eight languages:

- JavaScript/TypeScript, PHP, Python, Java, Ruby, C#, Go — XSS, CRLF, XXE,
  prototype pollution, mass assignment, reflected CORS, JWT confusion, command
  injection, SQL injection, path traversal, unsafe deserialisation, SSRF, open
  redirect, disabled TLS verification;
- HTML/Templates (Jinja/Django, ERB/Rails, Blade, Razor, Go templates, Angular,
  Vue, Handlebars, JSP) — the escaping choices that turn a value into markup
  (`|safe`, `raw`, `html_safe`, `@Html.Raw`, `template.HTML`, `mark_safe`,
  `bypassSecurityTrustHtml`, `v-html`, triple-stash, a JSP scriptlet).

Every rule maps to an objective category and has a guarded twin in
`tests/test_scan_web_app.py`. A flag is a lead: the pack is a regex over source
text, not a type-aware dataflow analysis, and a template's runtime context is not
modelled.

## Honest limits

- The read-only surface is one parameter per URL and a GET. There is no
  multi-step flow, no authenticated crawl beyond a supplied header, and no
  browser-level exploitation.
- A reproduction proves the signal is stable and that the control lacks it. It
  does not prove a victim: a reflected payload parsed into an element is a real
  injection, not yet a stolen session, and no state-changing verification runs.
- The browser engine is optional. Without a chromium binary the honest ceiling is
  `REPRODUCED`, and the record says so rather than claiming a distinct family.
- Stored XSS needs the operator to name the form and the rendering page; BOLA
  needs a marker that proves the response is the object; GraphQL needs the
  endpoint.
- A probe observes a response. It does not prove a victim, and a lead is not a
  finding.
- The tools are leads too. A missing binary is `unavailable`, never "clean".
- The web truth record proves the service answered the reproduction. It does not
  prove the service is vulnerable.
- No path here sends a destructive request, tests a live target without an
  authorization record, or follows a redirect.

## Acceptance bars

- `tests/test_web_probe.py`, `tests/test_web_probe_extra.py` — the read-only
  families on a real local server, vulnerable and guarded.
- `tests/test_web_active.py` — stored XSS, BOLA and introspection, vulnerable and
  guarded, plus the out-of-scope refusal before the POST.
- `tests/test_web_record.py` — the truth record, the target-aware validator, the
  evidence refusal and a confirmation that needs the review.
- `tests/test_web_scan.py` — the orchestration: which tool runs on which URL, the
  wordlist skip, the unknown-tool refusal.
- `tests/test_scan_web.py`, `tests/test_scan_web_app.py` — every web rule on its
  twin.
- `tests/test_web_congruence.py` — the equivalence relations on a real local
  server: a path variant that skips the gate, a HEAD that bypasses it, a rewrite
  header that bypasses it, BOLA under a second identity, and the negatives that
  keep it honest (a volatile page, a redirect, an unimplemented method, a
  spelling that is not routed, an unauthorized resource that is never sent).
- `tests/test_web_repro.py` — the second implementation and the control: fires on
  the vulnerable twin and not on the guarded one, `CONTROL_ALSO_VULNERABLE` when
  both fire, `UNCONTROLLED` without a control, `BLOCKED` before the request when
  the gate refuses, curl as a same-family re-run, and a browser run as the only
  `VERIFIED` (distinct-family) verdict.

## Pacing, and where a web outcome teaches the loop

Every request the active probes make goes through the noise governor
(`blackheart.noise.paced`), so with `BLACKHEART_NOISE_PROFILE` set a live probe is
rate- and burst-limited per host, backs off on 429/503, and cannot become a load
test against a production service. Without the variable the call is a no-op, so
offline tests never sleep. `tests/test_web_active.py` pins it: a probe run must
route its request through the governor, naming the host.

A web finding carries the same objective `category` mapping as a contract finding
(`web/record.py`), so `blackheart learn bounty` attributes an accepted or paid web
outcome to its class exactly as it does a contract outcome -- one learning loop,
both domains. See `docs/BOUNTY.md` ("Learning from the outcome").

## The dApp frontend (web3)

`blackheart web3 <path>` reads a frontend's own source and flags the class where a
connected wallet is made to sign or send something the user did not intend: a
transaction whose `to`/`data`/`value` is derived from an untrusted source
(`tx-construction`), `eth_sign` (`signature-raw-hash`), a typed-data domain with no
`chainId`/`verifyingContract` (`signature-domain`), an unbounded approval
(`approval-unbounded`), and an approval whose spender is a variable
(`approval-spender-variable`). A lead is never a finding, and the guarded twin must
stay clean.

**A bundled asset is refused, not read.** These rules match identifiers and
statement structure, and a minifier renames and flattens both, so on a bundle every
match is a coincidence. Measured on a real Next.js build (89 chunks): the rules
produced 59 leads and **all 59 were false positives** -- a React dialog read as a
signature domain, a library's `AbiParameters` error text as a transaction, the
Turbopack runtime as a raw-hash signer. `is_minified` now refuses such a file on two
signals, either sufficient: the bundler's own preamble (Turbopack, webpack, SystemJS,
Vite -- present in 88 of those 89 chunks and in no hand-written source), or whitespace
density below 0.10 (bundled code measured 0.005-0.079, source 0.116-0.211). Density
rather than line length, because a minified file re-wrapped with short lines stays dense
while a real source file carrying one long data URI stays sparse -- so the rule neither
misses the first nor refuses the second. A refused file is named in the report
(`files_minified`, `minified_files`), and only what is source is analysed. The
residual limit is a bundle from an unknown bundler that has also been re-formatted with
normal indentation: it carries neither signal and is read. `files_read` is printed beside
the leads, so what was read is always visible. The same 89
chunks now yield **0 leads, verdict `UNSUPPORTED`, exit 2**.

`UNSUPPORTED` is also the verdict when nothing analysable was read at all, because a
rule that read nothing has not examined a surface: a tree of bundles, or an empty
directory, must never read as `NO_LEADS`. The guarded direction is pinned too -- the
vulnerable and guarded source fixtures are never refused, and a real lead beside a
bundle is still reported. Acceptance bar: `tests/test_web3.py`; fixture:
`tests/fixtures/web3_minified/bundle.min.js`; the detector is `blackheart/web3/__init__.py`.
