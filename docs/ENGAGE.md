# Program engagement — `blackheart engage`

`blackheart engage` is the **workflow** layer around the engines that already
exist. It adds no search engine: it names the steps a real engagement follows,
runs the read-only ones, and renders a finding into the artifacts a program
actually asks for.

## The two rules

1. **A candidate is a lead, never a finding.** `engage run` records flags from
   the rule pack; none of them is a vulnerability until a PoC reproduces it and
   an independent review confirms it.
2. **A live finding is never written into a tracked path.** The disclosure guard
   refuses to write into a path inside a git repository unless that path is
   gitignored (or `--force` is passed). The repository is public; committing a
   live finding is a disclosure.

## Commands

### `blackheart engage plan`

Produces a deterministic, digest-bearing plan with nine steps: `intake`,
`recon`, `surface`, `recall`, `question`, `candidates`, `proof`, `report`,
`submit`. `--json` prints the machine-readable form.

```
blackheart engage plan --program acme --repo https://github.com/acme/protocol \
    --contact security@acme.test --scope https://acme.test/scope
```

### `blackheart engage run`

Clones the target **read-only** into `--workdir`, records a tree digest, runs the
dependency-free rule pack (`scan_tree`) and, when Solidity is present, the
ingester. It reports `SCANNED` / `BLOCKED` / `EMPTY`, the languages it opened,
the flag count and a short note list. It never confirms anything, and it deletes
the clone unless `--keep` is given.

```
blackheart engage run --program acme --repo https://github.com/acme/protocol --json
```

### `blackheart engage report`

Reads a `FindingRecord` from the findings store and writes `report.md`,
`email.txt` and `report.pdf` into `--out`. The disclosure guard runs first.

```
blackheart engage report --finding F-1 --out report/
```

## The PDF writer

`blackheart/engage/pdf.py` writes the PDF format directly (stdlib only), because
the repository has no runtime dependencies. A4, Helvetica / Helvetica-Bold /
Courier, paginated, with a page footer.

## The report gate

`render_report` is a submission package, so it runs the triage gate before it
writes anything. Three checks, in order, each refusing with the reason:

1. **verdict** -- the record must be `CONFIRMED`; a `STRONGLY_SUPPORTED`,
   `UNCONFIRMED`, `FALSE_POSITIVE` or `INFORMATIONAL` record is refused
   (`... verdict is X, not CONFIRMED`). A live deployment does not make a lead a
   finding.
2. **deployment liveness** -- `LIVE`, or a recorded `source_only_authorized`
   program policy (`skills/finding-triage`).
3. **evidence gate** -- `FindingRecord.missing_confirmation_fields()` must be
   empty, so a hand-edited `CONFIRMED` flag cannot render a package.

`blackheart pipeline --report` and `blackheart report` apply the same gate: the
pipeline records a `REFUSED` stage (never a silent skip) and the `report` command
exits 2, naming the blocker. `--draft` is the explicit operator override for an
internal draft, and the rendered text always states the real classification.

## The disclosure guard

`disclosure_guard(out)` finds the nearest existing ancestor of `out`, resolves
the enclosing git repository, and checks that each output file (`report.md`,
`email.txt`, `report.pdf`) is ignored. A path inside the repository that is not
ignored is refused with a message naming the remedy.

## Acceptance bar

`tests/test_engage.py`: plan determinism and completeness, plan round-trip, PDF
validity, report rendering, the report gate (a non-`CONFIRMED` verdict and an
unsatisfied evidence gate are both refused), the guard (refuses a tracked path, allows an ignored
one and one outside the repository), a blocked run without a repo or git, and an
end-to-end `run` against a local git repository.

## Honest limits

- `run` clones read-only and runs the **existing** engines; it confirms nothing.
  A `SCANNED` result with zero flags is not "clean".
- The report renders whatever the finding record contains; a thin record makes a
  thin report.
- The PDF writer is text-only: no images, no embedded fonts, latin-1 text.
- Submission is never automated; the operator sends.
