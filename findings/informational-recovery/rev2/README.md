# informational-recovery / rev2

Engine-assisted re-check of the previously investigated targets (Across excluded).
Rev1 in the parent directory is unchanged.

- `REPORT.md` — executive summary, target inventory, results, limitations.
- `RECHECK.md` — every one of the 30 leads with a verdict and a reason.
- `leads/<target>/surface.md` — the raw ingestion output (surface + leads) per target.

Reproduce:

```bash
python3 -m blackheart ingest /tmp/neg-risk/src --out leads/neg-risk
python3 -m blackheart ingest /tmp/neg-risk/src/WrappedCollateral.sol --synthesize --depth 2
python3 -m blackheart capability
```

The source trees live under `/tmp` and are not part of this repository; the
`surface.md` files are the captured evidence, and `SHA256SUMS.txt` pins them.
