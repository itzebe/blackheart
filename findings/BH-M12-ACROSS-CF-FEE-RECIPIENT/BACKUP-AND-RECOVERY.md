# Backup and recovery — BH-M12-ACROSS-CF-FEE-RECIPIENT

This document records the **offline, independent backup** of the archived Mission 12 evidence and
proves it can be recovered. It does **not** modify the original assessment, evidence, PoCs, or the
archive checksum manifest.

## Backup artifact

| Field | Value |
|---|---|
| Backup filename | `blackheart-across-m12-evidence-v1.bundle` |
| Format | `git bundle --all` — **complete** repository history (51 commits, not shallow) |
| Bundle SHA256 | `4c79f30efff33634b3561605ed73d9dd19ae3529c0037971aba7de37888af5a6` |
| Bundle size | 5,146,691 bytes (≈5.0 MB) |
| Finding ID | BH-M12-ACROSS-CF-FEE-RECIPIENT |
| Source repository | `https://github.com/itzebe/blackheart` (**private**) |
| Source branch | `main` |
| Source commit SHA | `14885493c8668dbf60214760e6ab8a44f9b1a498` |
| Annotated tag | `blackheart-across-m12-evidence-v1` |
| Tag object SHA | `90f037b94cd25338546bb44aca7dc0a7e6a49f8d` |
| Archive directory | `findings/BH-M12-ACROSS-CF-FEE-RECIPIENT/` |
| Archive file count | 77 |
| Archive size | 44 MB |
| Checksum entries | 76 (`SHA256SUMS.txt`) |

## Backup locations (two copies, two physical devices)

| Copy | Path | Device (`st_dev`) | Media |
|---|---|---|---|
| A | `/workspace/backups/blackheart/blackheart-across-m12-evidence-v1.bundle` | 66309 | `nvme0n2` (`/workspace`) |
| B | `/home/openhands/blackheart-backups/blackheart-across-m12-evidence-v1.bundle` | 224 | overlay root (`nvme0n1`) |

The two copies are on **different physical devices** (distinct `st_dev`), so a failure of one disk
does not take out the other. Both copies were verified as git bundles and both were used to perform
a successful restore.

A companion `BACKUP-MANIFEST.txt` sits beside each copy.

## Restore commands

```bash
# From either bundle copy (Copy A shown; Copy B is identical):
git clone --branch blackheart-across-m12-evidence-v1 \
  /workspace/backups/blackheart/blackheart-across-m12-evidence-v1.bundle \
  blackheart-restored
cd blackheart-restored
git rev-parse HEAD            # must print 14885493c8668dbf60214760e6ab8a44f9b1a498
git cat-file -t blackheart-across-m12-evidence-v1   # must print: tag
```

## Verification commands

```bash
# 1. Bundle integrity (before cloning)
git bundle verify /workspace/backups/blackheart/blackheart-across-m12-evidence-v1.bundle
#    -> "records a complete history", refs: refs/heads/main + refs/tags/blackheart-across-m12-evidence-v1

# 2. Bundle checksum
sha256sum /workspace/backups/blackheart/blackheart-across-m12-evidence-v1.bundle
#    -> 4c79f30efff33634b3561605ed73d9dd19ae3529c0037971aba7de37888af5a6

# 3. Archive integrity (after cloning)
cd blackheart-restored/findings/BH-M12-ACROSS-CF-FEE-RECIPIENT
find . -type f -not -name SHA256SUMS.txt | wc -l    # 77 files (pre-BACKUP-AND-RECOVERY.md)
sha256sum -c SHA256SUMS.txt                          # 76/76 OK
```

## Successful restore results (2026-11-17)

Two independent restores were performed — one from **each** bundle copy:

| Check | Copy A restore | Copy B restore |
|---|---|---|
| Restored commit | `1488549…` ✓ | `1488549…` ✓ |
| Annotated tag object type | `tag` ✓ | `tag` ✓ |
| Tag object SHA | `90f037b9…` ✓ | `90f037b9…` ✓ |
| Archive files | 77 ✓ | 77 ✓ |
| Checksum verification | **76/76 OK** ✓ | **76/76 OK** ✓ |
| Mainnet-fork PoC present | `poc/Blackheart_M12_LiveRouteFeeTheft.t.sol` ✓ | ✓ |
| Transaction evidence present | `transactions/tx-exec-2*.json`, `…-raw-input.txt` ✓ | ✓ |
| Reproduction scripts present | `reproduction/{rpc,decode_exec,verify_leaf,…}.py` ✓ | ✓ |
| README recovery instructions | present ✓ | ✓ |

The restored copy is byte-for-byte identical to the authoritative archive (same commit, same
checksums).

## What the bundle contains

The bundle holds the **full repository history** (`--all`), the exact annotated tag, the source
commit, and therefore all 77 archived files. It does **not** contain git-ignored material —
notably `research/private/*` (the private findings store), `harnesses/*/vendor/*` (re-fetched by
`fetch.sh`), build output, or local environment files. A secret scan of the restored tree found no
credentials, tokens, or keys.

## Remaining backup limitations

1. **Both offline copies are on the same host.** They are on two distinct physical disks, which
   protects against single-disk failure, but not against loss of the whole machine or its provider.
   There is currently **no off-site / third-party copy**.
2. **The only off-host copy is the private GitHub repository** (`itzebe/blackheart`). No second
   remote, cold-storage archive, or encrypted external drive is configured. A fully independent,
   geographically separate copy remains **outstanding**.
3. The bundle is **unencrypted**. It contains unpublished vulnerability research; any transfer to
   other storage should be encrypted.
4. The bundle is a point-in-time snapshot. If the archive changes in future, a new bundle must be
   created and re-verified.

> **This is not full backup redundancy.** Two copies on one host plus one private remote is
> adequate for single-disk and repository loss, but not for loss of the host or its cloud
> provider. An off-site copy is still required to claim true disaster-recovery coverage.
