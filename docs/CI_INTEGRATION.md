# CI integration

BLACKHEART fits a pipeline as a **fail-closed scanner** (leads you triage) plus,
for a live engagement, a **findings baseline** (a release gate that fails only on
genuinely new, evidenced findings). Everything is one command; nothing shells out
to a cloud service.

## The gate

`blackheart scan <path>` scans any source tree with the in-engine rule packs and
exits with a machine-readable status:

| exit | meaning |
|---|---|
| `0` | nothing at or above the threshold (or no threshold set) |
| `1` | a lead is at/above `--fail-on-severity LEVEL`, or any lead with `--fail-on-lead` |
| `2` | **BLOCKED** — a production language had no rule pack (never "clean") |

`--fail-on-severity {info,low,medium,high,critical}` is the practical CI gate:
fail on HIGH/CRITICAL only, not on every low informational lead.

```bash
# Triage reports: always emit SARIF, never fail the build on mere leads
python -m blackheart scan . --sarif blackheart.sarif

# Release gate: fail on HIGH or CRITICAL leads
python -m blackheart scan . --fail-on-severity high
```

A **lead is never a finding.** A `2`/BLOCKED exit is not a clean result — either
add the missing rule pack or record an explicit, conscious exception with
`--allow-unscanned LANG`.

## SARIF

`--sarif PATH` (or `-` for stdout) writes **SARIF 2.1.0**, which GitHub, GitLab,
and most CI dashboards ingest directly into their Security/Code-scanning tab.

## Findings baseline (engagement release gate)

For a repository under active audit, the `findings` store is the source of truth
and the baseline is content-addressed (the same fingerprint SARIF emits):

```bash
blackheart baseline create --out .blackheart/baseline.json     # pin current findings
blackheart baseline compare --baseline .blackheart/baseline.json --fail-on-new
```

`--fail-on-new` exits `1` when a finding is **new / changed** against the pinned
baseline; a verdict or severity *move* is `changed`, not new. This is the gate
that should block a release.

## Health check

`blackheart doctor --json` fails closed on a structural problem (an unmodelled
attack class, an inconsistent taxonomy ledger) and warns on missing optional
tools. Run it as a job step so a broken install never looks green.

## Copy-paste workflow

`docs/ci/blackheart-scan.yml` is a ready-to-use GitHub Actions workflow: install,
`doctor`, produce + upload SARIF, and fail on HIGH/CRITICAL leads. Copy it to
`.github/workflows/blackheart-scan.yml` and adjust the path / thresholds.

Run `blackheart scan --help` for every option.
