# Capability reuse

## What is reused, and keyed by what

| Artefact | Location | Key | Reused when |
|---|---|---|---|
| engagement record | `<base>/<id>/engagement.json` | engagement id | `--resume`, `status` |
| technology report | `<base>/<id>/technology.json` | id | every resume |
| toolchain report + manifest | `<base>/<id>/toolchain.json`, `<store>/toolchains/<tree-digest>.json` | tree digest | the same tree, while its tools still resolve |
| adapter registry | `<store>/adapters/registry.json` + one record per adapter | descriptor digest | a descriptor that already validated, while it still probes READY |
| research result | `<base>/<id>/research.json` | source digest + depth + budget | a re-run with unchanged inputs |
| findings | `research/private/findings` (store-path override) | content-derived id | every run |
| evidence | `research/private/evidence` | content-addressed | every run |
| installed tools | the host (`~/.local/bin`, `~/.blackheart/bin`, …) | `resolve_tool` | every run |

The engagement directory is per-id, so two engagements never share a record, a
log or a research artefact. The toolchain and adapter stores are per-*store*, so
an operator can keep one warm store and reuse it across programmes.

## Measured — **implemented, tested**

```
$ python3 -m blackheart universal run --bundle ... --source ... --store /tmp/bhdemo/store ...
  provision COMPLETED READY
$ python3 -m blackheart universal run --bundle ... --source ... --store /tmp/bhdemo/store ...
  provision COMPLETED REUSED
```

`tests/test_universal.py::test_a_second_run_reuses_the_toolchain_and_the_research`
pins both halves: the second run reports `REUSED`, and the research artefact is
the recorded one (the run does not redo the search).

```
$ python3 -m pytest tests/test_universal.py -q -k "reuse"
1 passed
```

## When it is rebuilt — **implemented, tested**

- A **tool** that no longer resolves is re-analysed as a gap, and `--install-tools`
  re-installs it (`gaps` → `INSTALLABLE`).
- An **adapter** whose descriptor changed (digest differs) is rebuilt and
  re-validated; the old registration is not reused.
- A **research artefact** whose source digest, depth or budget differs is not
  reused — the key includes all three, so a deeper run is a new run.
- A **failed install** rolls back exactly what it added
  (`test_rollback_removes_only_what_the_build_added`).

## Partial

- Reuse is per-host by default; **transfer is now implemented** (2026-12-26,
  below).
- The toolchain manifest keys on the **tree digest**, and a cached manifest is
  reused only while every tool it names still resolves. A tool that silently
  changed version is still `PRESENT`; the manifest records versions but does not
  invalidate on a version change.

## Cross-host transfer and reuse — implemented (2026-12-26)

`blackheart/universal/transfer.py`, driven by `universal export-store`,
`universal import-store` and `universal verify`.

* `export-store` writes a deterministic tar archive of the capability store and
  the engagement records, plus a per-file SHA-256 manifest and the store's own
  verdict (`verified store: True|False`). It refuses to export a store that does
  not verify.
* `import-store` refuses: a manifest mismatch, an archive whose independently
  supplied pin (`--sha256`) does not match, and an archive member that escapes
  the extraction root. It then **re-resolves every tool the store names** and
  reports which ones this host still lacks: a record that says a tool was
  installed elsewhere is provenance, not availability.
* `universal verify` walks the capability hash chain (`integrity.verify_chain`),
  every engagement record's content digest, and refuses an empty store — "no
  chain to verify" — because a vacuous pass is the one answer this layer must
  never give.

Measured, same host, two stores:

```
$ python3 -m blackheart universal export-store --store /tmp/bhmove3/store \
    --out /tmp/bhmove3-bundle.tar.gz
exported 4 file(s) -> /tmp/bhmove3-bundle.tar.gz
  sha256: 0b1caa47f4414f33239acca13d783d5b52919a6d1a7b574a402026fac75c0496
  verified store: True
$ python3 -m blackheart universal import-store --archive /tmp/bhmove3-bundle.tar.gz \
    --store /tmp/bhmove3-import
IMPORTED: restored and manifest-verified
```

A tool accepted through `universal tools accept` is recorded in an overlay
registry (`~/.blackheart/universal/tools.json`) that every later engagement reads
through `OverlayRegistry`, so an accepted tool is not searched for again. The
runtimes registry (`universal runtimes status`) is the same idea for chain
execution: a chain is `READY` only when its resolved binary answers, and the
answer is cached per invocation, not assumed.

## Not implemented

- A **capability record with versions and invalidation** as a first-class object
  (the mission's "versioned capability records"): the pieces exist (report files
  carry tool versions and timestamps) but there is no single capability ledger
  that invalidates a cached research result when a tool version changes.
- **Authenticity of an imported store.** Integrity is verified (digests, pin);
  provenance is not signed. `blackheart artifact sign` (ML-DSA) exists and is not
  applied here.
