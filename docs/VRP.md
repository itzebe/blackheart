# Google VRP program layer

`blackheart/vrp/` answers two questions **before** any engine runs:

1. Which official Google program (if any) covers this asset?
2. What evidence does that program's published rules require?

It is deliberately separate from the universal engine: nothing in `ingest`,
`hunt` or the certifier knows the word "Google". Adding a program is a row in
`PROGRAMS` plus its official URL — never a change to a search engine.

```bash
blackheart vrp --programs
blackheart vrp github.com/google/boringssl
blackheart vrp https://chromewebstore.google.com/detail/abc --json
blackheart vrp --fetch-policy google-oss
blackheart vrp github.com/google/boringssl --policy-ref google-oss:8f2c1d4a9b7e0356
```

## A policy is verified by a snapshot, never by a string

`authorized=True` requires a **stored, hashed, dated snapshot** of that program's
official rules. `--fetch-policy ID` fetches the program's own URL over HTTPS
(a non-HTTPS URL is refused before any request), records the final URL, the
retrieval time, the byte count and the SHA-256, and stores it under
`~/.blackheart/vrp/policies/` (override with `--snapshot-dir` or
`$BLACKHEART_VRP_POLICY_STORE`).

The reference it prints is `<program>:<sha256-prefix>`, and `--policy-ref` is
honoured only when a stored snapshot **re-hashes** to that prefix. Two
consequences are load-bearing:

- a reference someone types is `NOT VERIFIED` with the reason, because there is
  no snapshot behind it;
- a snapshot whose text was edited fails, because the digest is recomputed from
  the text.

Each fetch also writes an immutable `<program>-<digest>.json`, so a reference
stays verifiable after a later fetch of the same program — a policy page changes
over time, and the reference names *one* snapshot of it, not "the rules".

A snapshot also records whether it is **substantive** (it contains rule text and
is not only a client-rendered shell). The question is asked of the **visible
prose**, never of the raw bytes: the title, the `meta description` and the
navigation are markup, and a page whose description happens to use the words a
rule uses has not thereby published a rule. A verification that proves integrity
but carries no readable rule says so: `rule text present: no - the page may be
client-rendered; read the rules in a browser`. Proving you hold a document is not
the same as having read it.

The flag is recomputed from the stored text on every verification rather than read
from the stored boolean, so a snapshot written by an older build — or edited to
claim it — cannot certify readable rules over a page that has none. Measured
2027-01-02: **all nine** official Google VRP pages fetch as this shell shape
(58–83 characters of visible prose, 1.6–2.2 % of the document), so for every
program the rules must be read in a browser before a routing is acted on.
`tests/test_vrp.py` pins both directions: a rendered shell is not substantive, and
a prose rules document is.

### Reading a sheet that only exists after JavaScript

`--fetch-policy <program> --render` takes a second reading through a real browser
(`chromium --dump-dom`, the same optional browser the web capture uses) when the
fetch is not substantive. The fetched bytes stay the **integrity authority** —
the SHA-256 a `--policy-ref` is checked against — and the browser-rendered prose
is stored beside them as `rendered_text`, carrying what a reader could actually
read. On the AI VRP page that is the difference between 58 characters (the title)
and ~22,900 characters of rules, so scope, tiers and exclusions become readable
and the snapshot verifies as `rule text present: yes`.

A render that cannot run is recorded as `render_detail` and leaves the snapshot
unreadable; it never reads as a page with no rules. A page that already carries
readable rules is not rendered again — the browser is spent only where it is
needed.

Every program names its **own** official document. Nine programs sharing one URL
is a claim about a page, not a citation, and `tests/test_vrp.py` fails if two
programs ever share a URL again.

## Programs covered

| id | surface |
| --- | --- |
| `chrome-vrp` | Chrome / Chromium, released-build reproduction |
| `chrome-extensions` | Chrome Web Store and extensions |
| `android` | Android and Google Devices |
| `chromeos` | ChromeOS |
| `google-cloud` | Google Cloud (own project only) |
| `google-oss` | Google open source (`github.com/google/*`, `*.googlesource.com`) |
| `alphabet` | Google and Alphabet web surfaces |
| `mobile-vrp` | first-party mobile apps |
| `ai-vrp` | Google AI surfaces, incl. the Gemini API / AI Studio host (`generativelanguage.googleapis.com`) |

Each row carries its `policy_url`, the asset patterns it covers, the proof bar a
report must meet, and its exclusions.

The AI VRP and the Cloud VRP are separated by the products they name, not by the
`googleapis.com` domain: the AI program's own tiers table puts AI Studio in scope
and excludes "Vertex AI or other Google Cloud products", so the Gemini API host
(`generativelanguage.googleapis.com`) routes to `ai-vrp` while Vertex
(`*-aiplatform.googleapis.com`) stays on `google-cloud`. Routing the Gemini API
host to `google-cloud` handed an operator the wrong scope, exclusions and reward
table; `tests/test_vrp.py` pins both directions.

## The two load-bearing rules

**A program is a claim about a document.** A routing is `authorized` only when
the caller supplies a verified policy snapshot (`policy_verified=True` **and** a
non-empty `policy_reference`, which `blackheart.program_intel` produces). Without
one, the routing says `authorized=False` and states the reason: passive analysis
at most.

**An unknown asset is not in scope.** There is no fuzzy host matching and no
"looks like Google". An asset that matches no declared pattern is
`program=None`, `authorized=False`, exit code 2.

## Exclusions are enforced, not documented

`support.google.com` matches the `alphabet` domain pattern, but the program
excludes it. `classify` reports the matched exclusion and refuses:

```bash
$ blackheart vrp https://support.google.com/faqs
program    : alphabet
authorized : False
  - asset matches an exclusion of alphabet: ^support\.google\.com$
```

## Proof requirements travel with the decision

A routing carries the program's `evidence_required`, so a researcher (or an
orchestrator) knows before starting that, for example, Chrome needs a
reproduction on a released build with no non-standard flags, and Google OSS needs
the affected commit, build instructions and a reproducer.

## Escape hatches that are deliberately absent

- There is no `--force` that authorises an asset.
- There is no implicit "Google-owned ⇒ in scope".
- There is no scoring or prioritisation in this layer: eligibility is the
  program's document, and the bounty gate (`blackheart bounty gate`) is the only
  place a payout determination is made.

## Limits

- The program table is a **snapshot** of the published structure. Policy text
  changes; a routing is only as current as the snapshot referenced by
  `--policy-ref`. Re-verify before acting.
- `chrome-vrp` routing complements, and does not replace, the local browser
  harness in `blackheart/chrome/` (`docs/CHROME_VRP.md`), which runs the actual
  probes on a build you control.
- This layer does not test anything and cannot find a vulnerability. It decides
  whether research is authorised and what evidence a report must carry.
