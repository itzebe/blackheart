"""A verifying key must carry the ceremony that produced it.

A zero-knowledge circuit is only as sound as its trusted setup: if toxic waste
survived the ceremony, a prover can forge proofs. Nothing in a repository can
prove the waste was destroyed, but a repository *can* be checked for whether it
records the ceremony at all: a verifying key or proving key with no transcript,
and a transcript whose hash does not match the key it names, are both visible.

The check reports ``PINNED`` only when a transcript exists and its hash matches
a key. That is provenance, never honesty.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from . import BLOCKED, LEAD, NO_LEADS, CheckResult, Lead, result

KEY_SUFFIXES = (".zkey", ".ptau", ".vk")
KEY_NAMES = ("verification_key.json", "verifier_key.json", "vk.json")
TRANSCRIPT_HINTS = ("ceremony", "transcript", "attestation", "trusted_setup")
_HEX64 = re.compile(r"\b([0-9a-fA-F]{64})\b")


def _keys(root: Path) -> list[Path]:
    found = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if path.suffix.lower() in KEY_SUFFIXES or path.name.lower() in KEY_NAMES:
            found.append(path)
    return sorted(found)


def _transcripts(root: Path) -> list[Path]:
    found = []
    for path in root.rglob("*"):
        if path.is_file() and any(h in path.name.lower() for h in TRANSCRIPT_HINTS):
            found.append(path)
    return sorted(found)


def inspect_ceremony(root: str | Path) -> CheckResult:
    """Report a verifying key with no ceremony transcript, or a hash mismatch."""
    root = Path(root)
    if not root.exists():
        return result("zk-ceremony", BLOCKED, detail={"error": f"{root} does not exist"})
    keys = _keys(root)
    transcripts = _transcripts(root)
    leads: list[Lead] = []
    if not keys:
        return result("zk-ceremony", NO_LEADS,
                      detail={"reason": "no verifying key in the tree"})
    key_hashes = {hashlib.sha256(path.read_bytes()).hexdigest(): path
                  for path in keys}
    recorded: set[str] = set()
    for path in transcripts:
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        recorded.update(m.group(1).lower() for m in _HEX64.finditer(text))
    if not transcripts:
        leads.append(Lead(
            "zk:no-transcript",
            "a verifying key is present with no ceremony transcript, so nothing "
            "records how the trusted setup was produced",
            {"keys": [str(p.relative_to(root)) for p in keys]}, "high"))
    elif not (recorded & set(key_hashes)):
        leads.append(Lead(
            "zk:hash-mismatch",
            "the ceremony transcript records no hash matching any key in the tree",
            {"keys": [str(p.relative_to(root)) for p in keys],
             "recorded": sorted(recorded)[:5]}, "high"))
    status = LEAD if leads else NO_LEADS
    return result("zk-ceremony", status, leads,
                  detail={"keys": len(keys), "transcripts": len(transcripts),
                          "matched": bool(recorded & set(key_hashes))})
