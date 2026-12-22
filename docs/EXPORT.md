# Tamper-evident export (`blackheart export`)

A recipient of a BLACKHEART findings bundle can verify it **without BLACKHEART,
its stores or the network**. `blackheart/exportverify.py` (standard library only)
is ported from ARTEX's `evidence/exportverify`.

## What it checks

- **Evidence integrity** — every evidence file's SHA-256 matches the manifest.
- **Chain integrity** — an optional chained-log head re-hashes from `GENESIS` to
  the manifest's head, using the same `content_hash`/`chain_hash` primitives the
  store uses (`blackheart/integrity.py`).
- **Archive pin** — the ZIP's own SHA-256 against a pin the recipient obtained
  through a channel they trust.

## The honesty rule

A pin without an independent SHA-256 is **`absent`, never `matched`**. A `PASS`
covers the bindings **present** in the archive; it says nothing about a finding or
an evidence file that was **left out**.

## Commands

```bash
blackheart export build --out bundle.zip [--finding F-1 ...] [--chain-log chain.jsonl]
blackheart export verify bundle.zip [--sha256 <64-hex>] [--json]
```

`verify` exits 0 = `PASS`, 1 = `FAIL`/`NO_EVIDENCE`, 2 = `REFUSED`.

## Limits

`verify_export` bounds the archive size, the entry count, the manifest size and
the expanded size; exceeding one refuses the archive (`REFUSED`) rather than
reading it.

## Acceptance bar

`tests/test_exportverify.py`: round-trip `PASS`; tampered evidence `FAIL`; pin
matched/mismatched/absent; chain re-hash and a tampered chain `FAIL`; a non-ZIP
`REFUSED`; no evidence `NO_EVIDENCE`.
