"""Tamper-evident export of a BLACKHEART findings bundle.

A recipient can verify an export without BLACKHEART, its stores or the network:

* every evidence file's SHA-256 must match the manifest;
* an optional chained-log head must re-hash to the manifest's head;
* the archive's own SHA-256 is compared with a pin the recipient obtained
  through a channel they trust.

Without such a pin the answer is ``ABSENT``, never ``MATCHED``. A pass covers
the bindings present in the archive; it says nothing about a finding or an
evidence file that was left out.

Ported from ARTEX's ``evidence/exportverify`` (stdlib-only, no database, no
network). See ``docs/EXPORT.md``.
"""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

from blackheart.integrity import GENESIS, chain_hash, content_hash

SCHEMA = "blackheart.export.v1"
MANIFEST = "manifest.json"
CHAIN = "chain.json"
EVIDENCE_DIR = "evidence"

PIN_ABSENT = "absent"
PIN_MATCHED = "matched"
PIN_MISMATCHED = "mismatched"

PASS = "PASS"
FAIL = "FAIL"
NO_EVIDENCE = "NO_EVIDENCE"
REFUSED = "REFUSED"


@dataclass(frozen=True)
class Limits:
    """Bound what the verifier reads; exceeding one refuses the archive."""

    max_archive_bytes: int = 1 << 30
    max_entries: int = 20000
    max_manifest_bytes: int = 4 << 20
    max_expanded_bytes: int = 4 << 30


@dataclass
class Failure:
    """One reason a check failed -- identifiers, entry names and digests only, never content."""

    finding_id: str = ""
    entry: str = ""
    check: str = ""
    reason: str = ""

    def as_dict(self) -> dict:
        return {"finding_id": self.finding_id, "entry": self.entry,
                "check": self.check, "reason": self.reason}


@dataclass
class ExportResult:
    """What the verifier established."""

    outcome: str = REFUSED
    refusal: str = ""
    sha256: str = ""
    archive_bytes: int = 0
    pin: str = PIN_ABSENT
    findings: int = 0
    evidence_checked: int = 0
    evidence_consistent: int = 0
    chain_checked: bool = False
    chain_consistent: bool = False
    failures: list[Failure] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "outcome": self.outcome, "refusal": self.refusal, "sha256": self.sha256,
            "archive_bytes": self.archive_bytes, "pin": self.pin,
            "findings": self.findings, "evidence_checked": self.evidence_checked,
            "evidence_consistent": self.evidence_consistent,
            "chain_checked": self.chain_checked, "chain_consistent": self.chain_consistent,
            "failures": [f.as_dict() for f in self.failures],
        }


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_pin(value: str) -> tuple[str, str]:
    """Normalize an expected SHA-256 (64 hex, optional ``sha256:`` prefix). Empty means no pin."""
    s = (value or "").strip()
    if not s:
        return "", ""
    if s.lower().startswith("sha256:"):
        s = s[7:]
    s = s.lower()
    if len(s) != 64 or any(c not in "0123456789abcdef" for c in s):
        return "", "expected SHA-256 must be 64 hexadecimal digits"
    return s, ""


def build_export(findings: Iterable, out_path, *, evidence_root=None,
                 chain_log_path=None) -> Path:
    """Bundle *findings*, their evidence files and (optionally) a chained-log state into a ZIP."""
    evidence_root = Path(evidence_root) if evidence_root else Path("research/private/evidence")
    manifest: dict[str, object] = {"schema": SCHEMA,
                                   "created": datetime.now(timezone.utc).isoformat()}
    entries: dict[str, bytes] = {}
    finding_rows: list[dict[str, object]] = []
    for rec in findings:
        d = rec.to_dict() if hasattr(rec, "to_dict") else dict(rec)
        evs: list[dict[str, str]] = []
        for ref in d.get("evidence") or []:
            ref = str(ref)
            p = evidence_root / ref
            if not p.is_file():
                continue
            data = p.read_bytes()
            entries[f"{EVIDENCE_DIR}/{ref}"] = data
            evs.append({"ref": ref, "sha256": _sha256(data)})
        finding_rows.append({
            "id": d.get("finding_id", ""),
            "title": d.get("title", ""),
            "verdict": str(d.get("verdict", "")),
            "fingerprint": d.get("fingerprint", ""),
            "evidence": evs,
        })
    manifest["findings"] = finding_rows
    if chain_log_path:
        from blackheart.chainedlog import ChainedLog
        log = ChainedLog(Path(chain_log_path))
        state = [ev for ev in log.events() if ev.get("type") == "state" and ev.get("content")]
        manifest["chain"] = {"head": log.head()[1], "length": len(state)}
        entries[CHAIN] = json.dumps({"entries": state}, default=str).encode("utf-8")
    entries[MANIFEST] = json.dumps(manifest, indent=2, default=str).encode("utf-8")
    out_path = Path(out_path)
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return out_path


def verify_export(path, *, expected_sha256: str = "",
                  limits: Optional[Limits] = None) -> ExportResult:
    """Verify the archive at *path*; *expected_sha256* is an independently supplied pin or ``""``."""
    limits = limits or Limits()
    res = ExportResult()
    pin, err = parse_pin(expected_sha256)
    if err:
        res.refusal = err
        return res
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        res.refusal = f"cannot read archive: {exc}"
        return res
    if len(data) > limits.max_archive_bytes:
        res.refusal = f"archive is {len(data)} bytes, over the {limits.max_archive_bytes} byte limit"
        return res
    res.archive_bytes = len(data)
    res.sha256 = _sha256(data)
    if pin:
        res.pin = PIN_MATCHED if pin == res.sha256 else PIN_MISMATCHED
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        res.refusal = "not a readable ZIP archive"
        return res
    names = zf.namelist()
    if len(names) > limits.max_entries:
        res.refusal = f"archive has {len(names)} entries, over the {limits.max_entries} entry limit"
        return res
    try:
        manifest = json.loads(zf.read(MANIFEST))
    except (KeyError, json.JSONDecodeError) as exc:
        res.refusal = f"manifest is missing or unreadable: {exc}"
        return res
    if manifest.get("schema") != SCHEMA:
        res.refusal = f"unsupported schema {manifest.get('schema')!r}"
        return res
    findings = manifest.get("findings") or []
    res.findings = len(findings)
    for f in findings:
        fid = f.get("id", "")
        for ev in f.get("evidence") or []:
            res.evidence_checked += 1
            ref = str(ev.get("ref", ""))
            want = str(ev.get("sha256", ""))
            try:
                blob = zf.read(f"{EVIDENCE_DIR}/{ref}")
            except KeyError:
                res.failures.append(Failure(fid, f"{EVIDENCE_DIR}/{ref}", "evidence", "missing"))
                continue
            got = _sha256(blob)
            if got == want:
                res.evidence_consistent += 1
            else:
                res.failures.append(Failure(fid, f"{EVIDENCE_DIR}/{ref}", "evidence",
                                            f"sha256 {got} != {want}"))
    chain = manifest.get("chain")
    if chain:
        res.chain_checked = True
        try:
            entries = json.loads(zf.read(CHAIN))["entries"]
        except (KeyError, json.JSONDecodeError):
            res.failures.append(Failure("", CHAIN, "chain", "missing or unreadable"))
            entries = None
        if entries is not None:
            res.chain_consistent = _chain_rehashes(entries, chain)
            if not res.chain_consistent:
                res.failures.append(Failure("", CHAIN, "chain",
                                            "chain does not re-hash to the manifest head"))
    if res.pin == PIN_MISMATCHED:
        res.failures.append(Failure("", "", "pin", f"archive sha256 {res.sha256} != pin {pin}"))
    if res.failures:
        res.outcome = FAIL
    elif res.evidence_checked == 0 and not res.chain_checked:
        res.outcome = NO_EVIDENCE
    else:
        res.outcome = PASS
    return res


def _chain_rehashes(entries: list, chain: dict) -> bool:
    """True when the entries re-hash from GENESIS to the manifest's head and length."""
    prev = GENESIS
    for i, ev in enumerate(entries):
        if ev.get("seq") != i or ev.get("prev") != prev:
            return False
        ch = content_hash(ev["content"])
        if ev.get("content_sha256") != ch:
            return False
        prev = chain_hash(i, ev.get("prev", ""), ch)
        if ev.get("chain_sha256") != prev:
            return False
    return prev == chain.get("head") and len(entries) == chain.get("length")
