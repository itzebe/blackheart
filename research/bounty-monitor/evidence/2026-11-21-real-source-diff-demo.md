# Real verified-source diff: Safe singleton 1.3.0 -> 1.4.1

**What this is.** A demonstration of `blackheart/watch/source.py` against two
real, publicly verified deployments, to prove the fetch/manifest/diff path works
on production source. It is **not** a detected deployment change: the
watchtower's baseline for Safe is v1.4.1, and no Safe implementation moved
during the observed window.

**Code run** (`python3 -` with stdin):

```python
from blackheart.watch.source import SourceClient, diff_bundles
s = SourceClient(timeout=30)
a = s.fetch(1, "0xd9Db270c1B5E3Bd161E8c8503c55cEABeE709552")
b = s.fetch(1, "0x41675C099F32341bf84BFc5382aF534df5C7461a")
print(diff_bundles(a, b).to_dict())
```

## Old bundle (Safe singleton v1.3.0)
- address: `0xd9db270c1b5e3bd161e8c8503c55ceabee709552`
- sourcify: https://sourcify.dev/server/v2/contract/1/0xd9Db270c1B5E3Bd161E8c8503c55cEABeE709552?fields=sources,compilation
- status: verified / match `exact_match`
- compiler: solc 0.7.6+commit.7338295f
- files: 43
- bundle fingerprint: `e1ff9f00c60b4d1f78b6e301fa148c11f09da2f4463b0b7a348372388bd26b21`

## New bundle (Safe singleton v1.4.1)
- address: `0x41675c099f32341bf84bfc5382af534df5c7461a`
- sourcify: https://sourcify.dev/server/v2/contract/1/0x41675C099F32341bf84BFc5382aF534df5C7461a?fields=sources,compilation
- status: verified / match `exact_match`
- compiler: solc 0.7.6+commit.7338295f
- files: 16
- bundle fingerprint: `bd4a04d7172dd214f5e2d695103a61b7f24edf966e658a8ed7fd4e80a6622dcc`

## Delta

- modified files: 13
- added files: 3
- removed files: 30
- security-sensitive changed functions: removeOwner, signature, signatureSplit, swapOwner, transferToken, withdraw
- unified diff: 44016 bytes, archived as
  `2026-11-21-safe-1.3.0-to-1.4.1.diff`

## Honest limitation this demo exposed

The mechanical function-name extractor scans changed lines, so comment/NatSpec
words such as `call`, `like`, `of` and `to` appear alongside real names
(`removeOwner`, `swapOwner`, `signatureSplit`). The sensitive subset is the
useful signal; the full list is a review aid, not a symbol table.
