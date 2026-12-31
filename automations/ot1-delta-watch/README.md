# OT1 delta watch

Hourly, read-only watch over the **OT1** repositories of the Google OSS VRP tier list.

The corpus has already been swept (gha-analyze, five hand-built class scans, zizmor at pedantic
level). What is left is the **delta**: a workflow written last week has not been through the
hardening passes the older ones have. This watcher records each repository's default-branch HEAD and,
when one moves, fetches only the changed `.github/`, `ci/`, `build/`, `scripts/`, `Makefile`,
`.bazelrc` and `MODULE.bazel` files and scans those.

## Checks

| Class | What it looks for |
|---|---|
| `FORK_GATE_MISSING` | `pull_request` on a non-GitHub runner with no `head.repo.full_name == github.repository` gate |
| `TEMPLATE_INJECTION_PRIV` | a privileged trigger (`pull_request_target`, `workflow_run`, `issue_comment`, `issues`) with an expression inside `run:` |
| `COMMENT_TOKEN_UNGUARDED` | a comment/issue trigger that reaches a secret with no permission guard in the file |
| `WORKFLOW_RUN_HEAD_TRUST` | `workflow_run` checking out `head_sha`/`head_branch` without an origin check |
| `CACHE_POISONING_PR_TARGET` | `pull_request_target` with `actions/cache` |
| `zizmor:*` | every zizmor finding on the fetched files (optional; skipped when zizmor is absent) |

Every finding is a **lead**: the watcher never tests, contacts or comments on a target repository.
It reads public metadata and workflow files only.

## State and output

- `state/ot1-heads.json` — repo → HEAD. Seeded from a local clone corpus when `OT1_CORPUS` is set,
  so the first run reports the delta since cloning.
- `delta/YYYY-MM-DD-HHMM.md` — written only when a delta yields candidates (tab-separated
  repo, class, path, detail).

## Running

```bash
GH_TOKEN=$GITHUB_TOKEN python3 main.py            # delta since the last run
GH_TOKEN=$GITHUB_TOKEN python3 main.py --baseline # print every HEAD, record the baseline
OT1_CORPUS=/workspace/targets/night GH_TOKEN=$GITHUB_TOKEN python3 main.py  # seed from clones
```

The GitHub workflow (`.github/workflows/ot1-delta-watch.yml`) restores the state cache, runs the
watcher hourly at minute 23, saves the new baseline and opens one issue when a delta has candidates.
