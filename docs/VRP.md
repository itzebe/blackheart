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
blackheart vrp github.com/google/boringssl --policy-ref program_intel:google-oss:2026-12-27
```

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
| `ai-vrp` | Google AI surfaces |

Each row carries its `policy_url`, the asset patterns it covers, the proof bar a
report must meet, and its exclusions.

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
