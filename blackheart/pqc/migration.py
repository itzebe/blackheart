"""Review the code a post-quantum migration adds -- not the primitive.

The risk in a PQ migration is not a lattice break. It is the code written to
move a protocol from ECDSA to ML-DSA: the verifier that now accepts two
algorithms, the rotation path that forgets to retire the old key, the bridge
that lets a legacy key claim a PQ key, and the hybrid account that is happy with
one share. Those bugs are exploitable *today*, against a deployed protocol, with
no quantum computer involved.

This module finds the shapes in real source and names, for each, the executable
model that can prove it:

  ===========================  ====================  =====================
  shape                        objective class       executable model
  ===========================  ====================  =====================
  hybrid accepted on one half  signature-bypass      pq-hybrid-downgrade
  rotation with no epoch       replay-forgery        pq-key-rotation-replay
  legacy claim with no proof   auth-bypass           pq-legacy-key-claim
  verifier with no domain      signature-bypass      pq-verifier-domain
  ===========================  ====================  =====================

Honesty rules, enforced here:

  * A hit is a **lead**, never a finding. Each lead names the model to run next,
    not a vulnerability.
  * Only a file that mentions a post-quantum primitive is in scope. A file that
    is skipped is **counted**, never silently ignored, and the verdict for an
    empty result is ``NO_LEADS_IN_SCOPE`` -- never "clean".
  * A control that is present in the file suppresses the lead; the rule is a
    detector, not a grep for a keyword.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..scan.engine import EXCLUDE_DIRS, SKIP_ROLES

#: Source extensions a migration can live in.
CODE_EXTENSIONS = frozenset({
    ".sol", ".vy", ".rs", ".go", ".py", ".ts", ".js", ".mjs", ".cjs",
    ".move", ".cairo", ".fc", ".func", ".tact", ".java", ".kt", ".swift",
})

#: A file is in scope only when it mentions a PQ primitive.
PQ_TERMS = re.compile(
    r"ml[-_ ]?dsa|ml[-_ ]?kem|dilithium|sphincs\+?|falcon|kyber|xmss|"
    r"\blms\b|post[-_ ]?quantum|\bpq[a-z_0-9]*\b",
    re.IGNORECASE,
)

_LEGACY_ALGS = r"(?:ecdsa|secp256k1|ed25519|eddsa|rsa|p-256|secp256r1)"
_PQ_ALGS = (r"(?:ml[-_ ]?dsa|ml[-_ ]?kem|dilithium|sphincs|falcon|kyber)")


@dataclass(frozen=True)
class MigrationRule:
    """One migration shape: a pattern, the control that would suppress it, and
    the executable model that can prove the shape."""

    key: str
    category: str
    severity: str
    pattern: re.Pattern
    control: re.Pattern
    model: str
    rationale: str
    question: str
    #: "file" checks the control anywhere in the file; "body" checks only the
    #: enclosing function, so an unrelated verifier cannot mask a claim.
    scope: str = "file"


@dataclass(frozen=True)
class MigrationLead:
    rule: str
    category: str
    severity: str
    model: str
    path: str
    line: int
    evidence: str
    rationale: str
    question: str

    def as_dict(self) -> dict:
        return {
            "rule": self.rule,
            "category": self.category,
            "severity": self.severity,
            "model": self.model,
            "location": f"{self.path}:{self.line}",
            "evidence": self.evidence,
            "rationale": self.rationale,
            "question": self.question,
        }


RULES: tuple[MigrationRule, ...] = (
    MigrationRule(
        key="pq-hybrid-or-verify",
        category="signature-bypass",
        severity="high",
        pattern=re.compile(
            rf"(?:verify|validate|check)[^\n]*(?:{_LEGACY_ALGS})[^\n]*"
            rf"(?:\|\||\bor\b)[^\n]*(?:{_PQ_ALGS})"
            rf"|(?:verify|validate|check)[^\n]*(?:{_PQ_ALGS})[^\n]*"
            rf"(?:\|\||\bor\b)[^\n]*(?:{_LEGACY_ALGS})",
            re.IGNORECASE,
        ),
        # The correct hybrid requires BOTH shares; `&&`/`and` is the control.
        control=re.compile(
            rf"(?:{_LEGACY_ALGS})[^\n]*(?:&&|\band\b)[^\n]*(?:{_PQ_ALGS})"
            rf"|(?:{_PQ_ALGS})[^\n]*(?:&&|\band\b)[^\n]*(?:{_LEGACY_ALGS})",
            re.IGNORECASE,
        ),
        model="pq-hybrid-downgrade",
        rationale=(
            "A hybrid verifier that accepts the legacy signature OR the PQ "
            "signature accepts the legacy one alone -- the downgrade that makes "
            "the migration pointless."),
        question=(
            "Does this verifier accept a request when only one of the two "
            "signatures verifies?"),
    ),
    MigrationRule(
        key="pq-rotation-without-epoch",
        category="replay-forgery",
        severity="high",
        pattern=re.compile(
            r"\b(?:rotate|set_signing_key|setSigningKey|update_key|updateKey|"
            r"change_key|changeKey|set_pubkey|setPublicKey|replace_key|"
            r"replaceKey)[A-Za-z_]*\s*\(",
            re.IGNORECASE,
        ),
        # An epoch/version/nonce is what makes a pre-rotation signature stale.
        control=re.compile(
            r"\b(?:epoch|version|nonce|seq|sequence|generation|rotation_counter)\b",
            re.IGNORECASE,
        ),
        model="pq-key-rotation-replay",
        rationale=(
            "A rotation path with no epoch or version does not invalidate "
            "signatures minted under the retired key, so one recorded message "
            "replays after rotation."),
        question=(
            "After this rotation, is a signature made with the old key still "
            "accepted?"),
    ),
    MigrationRule(
        key="pq-legacy-claim-without-proof",
        category="auth-bypass",
        severity="critical",
        pattern=re.compile(
            r"\b(?:claim|migrate|register|bind|link)[A-Za-z_]*\s*\([^\n]*"
            r"(?:pq|quantum|pubkey|public_key|mldsa|dilithium|sphincs)",
            re.IGNORECASE,
        ),
        # The legacy holder must prove control; a proof/verify/auth check is it.
        control=re.compile(
            r"\b(?:proof\w*|pop\b|verify\w*|require_auth\w*|check_signature\w*|"
            r"signature_valid\w*|ecrecover\w*)",
            re.IGNORECASE,
        ),
        model="pq-legacy-key-claim",
        rationale=(
            "A claim/migration entry point that binds a PQ key without proving "
            "control of the legacy identity lets an attacker bind their own key "
            "to the victim and authenticate as them."),
        question=(
            "Can someone who only reads the victim's public legacy key bind a PQ "
            "key to that identity?"),
        scope="body",
    ),
    MigrationRule(
        key="pq-verify-without-domain",
        category="signature-bypass",
        severity="high",
        pattern=re.compile(
            rf"(?:verify|validate|check)[A-Za-z_]*\s*\([^\n]*(?:{_PQ_ALGS})",
            re.IGNORECASE,
        ),
        # Domain separation is what stops a session signature authorising an
        # account action (and a legacy signature passing as a PQ one).
        control=re.compile(
            r"\b(?:domain|context|purpose|algorithm|\balg\b|scheme|"
            r"domain_separator|domainSeparator)\b",
            re.IGNORECASE,
        ),
        model="pq-verifier-domain",
        rationale=(
            "A PQ verifier that does not bind the signature to its domain and "
            "algorithm accepts a signature minted for another context."),
        question=(
            "Can a signature made for one account/context verify in another, or "
            "for another algorithm?"),
    ),
)


@dataclass
class MigrationReport:
    root: str
    files_seen: int = 0
    files_in_scope: int = 0
    skipped_non_pq: int = 0
    leads: list[MigrationLead] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        return "LEADS" if self.leads else "NO_LEADS_IN_SCOPE"

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "verdict": self.verdict,
            "files_seen": self.files_seen,
            "files_in_scope": self.files_in_scope,
            "skipped_non_pq": self.skipped_non_pq,
            "lead_count": len(self.leads),
            "leads": [lead.as_dict() for lead in self.leads],
            "note": (
                "A migration lead is a shape, not a vulnerability. Each names the "
                "executable model that can prove it. NO_LEADS_IN_SCOPE means the "
                "rules found nothing in the files that mention a PQ primitive; it "
                "does not mean the migration is sound."
            ),
        }


def _iter_code_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in dirnames
            if d not in EXCLUDE_DIRS and d.casefold() not in SKIP_ROLES
        ]
        for name in filenames:
            path = Path(dirpath) / name
            if path.suffix.lower() in CODE_EXTENSIONS:
                yield path


def _enclosing_body(text: str, index: int, max_chars: int = 4000) -> str:
    """The brace-balanced body of the function starting at ``index``.

    Falls back to a short window for brace-less languages, so a control check is
    still bounded to the construct rather than the whole file.
    """
    brace = text.find("{", index)
    if brace == -1 or brace - index > 400:
        end = text.find("\n\n", index)
        return text[index:end if end != -1 else index + 600]
    depth = 0
    limit = min(len(text), brace + max_chars)
    for pos in range(brace, limit):
        char = text[pos]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[index:pos + 1]
    return text[index:limit]


def scan_migration(root: str | Path) -> MigrationReport:
    """Scan ``root`` for PQ-migration shapes. Never raises on unreadable files."""
    root = Path(root).expanduser()
    report = MigrationReport(root=str(root))
    for path in _iter_code_files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        report.files_seen += 1
        if not PQ_TERMS.search(text):
            report.skipped_non_pq += 1
            continue
        report.files_in_scope += 1
        for rule in RULES:
            if rule.scope == "file" and rule.control.search(text):
                continue
            for match in rule.pattern.finditer(text):
                scope_text = (_enclosing_body(text, match.start())
                              if rule.scope == "body" else text)
                if rule.control.search(scope_text):
                    continue
                line = text.count("\n", 0, match.start()) + 1
                evidence = text.splitlines()[line - 1].strip()[:200]
                report.leads.append(MigrationLead(
                    rule=rule.key, category=rule.category, severity=rule.severity,
                    model=rule.model, path=str(path), line=line,
                    evidence=evidence,
                    rationale=rule.rationale, question=rule.question,
                ))
                break
    return report


def render(report: MigrationReport) -> str:
    lines = [
        f"post-quantum migration review: {report.root}",
        f"files seen: {report.files_seen}  in scope (mention a PQ primitive): "
        f"{report.files_in_scope}  skipped (no PQ term): {report.skipped_non_pq}",
    ]
    for lead in report.leads:
        lines.append(
            f"  [{lead.severity.upper():8}] {lead.rule:32} {lead.path}:{lead.line}"
            f"\n      model to run: {lead.model}"
            f"\n      {lead.rationale}"
            f"\n      question: {lead.question}")
    if not report.leads:
        lines.append(
            "  NO_LEADS_IN_SCOPE: the rules found no migration shape in the files "
            "that mention a PQ primitive. This is not a clean bill of health.")
    else:
        lines.append(
            f"\n{len(report.leads)} lead(s). A lead is a shape, not a finding; "
            "run the named model to try to prove it.")
    return "\n".join(lines)


def to_json(report: MigrationReport) -> str:
    return json.dumps(report.to_dict(), indent=2)
