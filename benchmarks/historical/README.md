# Historical recall — the case manifest

`manifest.json` here declares the benchmark cases; `blackheart benchmark run`
writes `scorecard.json`/`scorecard.md` beside it (both git-ignored, because they
are measurements of a commit, not sources). Fetched sources land in the
git-ignored `vendor/`.

The method, the current baseline, the failure taxonomy and the honesty rules live
in [`docs/BENCHMARK.md`](../../docs/BENCHMARK.md).
