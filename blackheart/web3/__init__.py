"""Web3 dApp transaction/signature construction analysis -- a lead, never a finding.

A dApp that builds a transaction or a signature from attacker-influenced state
lets an attacker alter what the user's connected wallet signs: a transfer to the
attacker, an unbounded approval, a signature replayed on another chain or against
another contract. This reads a frontend tree (JS/TS/HTML) and emits *leads* for
the shapes where a security-critical field is not a literal and the file also
reads an untrusted source, or where a signature scheme is used in a replayable
way.

The "untrusted source in the same file" signal is coarse -- it is not a proof of
taint -- so every lead states its reason, and the guarded twin (a dApp that
hardcodes the fields, pins the domain, and approves an exact amount) must
produce no lead. A clean read is "no lead in the read surface", never "safe".

Acceptance bar: ``tests/test_web3.py``.
"""

from __future__ import annotations

import dataclasses
import re
from pathlib import Path

SOURCE_SUFFIXES = (
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html", ".htm", ".vue", ".svelte",
)
SKIP_DIRS = {
    "node_modules", "dist", "build", "out", ".git", "coverage", ".next",
    "vendor", ".cache", ".turbo",
}

# A source of attacker-influenced input in a browser dApp.
_UNTRUSTED = re.compile(
    r"location\.(?:search|hash|href)\b|URLSearchParams|document\.referrer\b|"
    r"window\.name\b|postMessage\b|localStorage|sessionStorage|useSearchParams|"
    r"useParams|searchParams\.get"
)
# A transaction-construction call (viem/ethers/web3/wagmi/metamask).
_TX_CALL = re.compile(
    r"eth_sendTransaction|sendTransaction\s*\(|sendRawTransaction|writeContract\s*\(|"
    r"\.writeContract\b|contract\.methods\.[A-Za-z_]\w*\s*\(|useWriteContract|useSendTransaction"
)
_SIGN_TYPED = re.compile(r"signTypedData(?:_v\d+)?|eth_signTypedData", re.I)
_ETH_SIGN = re.compile(r"\beth_sign\b(?!TypedData)")
_APPROVE = re.compile(r"\b(?:approve|permit)\s*\(")
_UNBOUNDED = re.compile(
    r"MaxUint256|2\s*\*\*\s*256\s*-\s*1|0x[fF]{64}|uint256\s*\(\s*-1\s*\)|"
    r"constants\.MaxUint256|BigNumber\.from\(\s*-1\s*\)|['\"]-1['\"]|"
    r"2n\s*\*\*\s*256n\s*-\s*1n"
)
_CHAIN_ID = re.compile(r"chainId")
_VERIFYING = re.compile(r"verifyingContract")


@dataclasses.dataclass(frozen=True)
class Web3Lead:
    family: str
    severity: str
    file: str
    line: int
    snippet: str
    reason: str
    remediation: str

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class Web3Report:
    root: str
    files_read: int
    files_skipped: int
    leads: list[Web3Lead]

    def verdict(self) -> str:
        return "LEADS" if self.leads else "NO_LEADS"

    def by_family(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for lead in self.leads:
            out[lead.family] = out.get(lead.family, 0) + 1
        return out

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "files_read": self.files_read,
            "files_skipped": self.files_skipped,
            "verdict": self.verdict(),
            "families": self.by_family(),
            "leads": [l.to_dict() for l in self.leads],
            "note": "a lead is never a finding; NO_LEADS means 'no lead in the read "
                    "surface', not 'safe'",
        }


def _walk(root: Path) -> tuple[list[Path], int]:
    files: list[Path] = []
    skipped = 0
    for p in root.rglob("*"):
        if p.is_dir():
            continue
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            skipped += 1
            continue
        if p.suffix.lower() in SOURCE_SUFFIXES:
            files.append(p)
    return sorted(files), skipped


def _line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def _snippet(text: str, idx: int, width: int = 140) -> str:
    start = text.rfind("\n", 0, idx) + 1
    end = text.find("\n", idx)
    end = len(text) if end == -1 else end
    return text[start:end].strip()[:width]


def _blank_comments(text: str) -> str:
    """Blank comments (positions and newlines preserved) so a commented-out
    ``eth_sign`` or URL is not a lead, while line numbers stay correct."""

    def _blank(m: "re.Match[str]") -> str:
        return re.sub(r"[^\n]", " ", m.group(0))

    text = re.sub(r"/\*.*?\*/", _blank, text, flags=re.S)
    text = re.sub(r"(?<!:)//[^\n]*", _blank, text)
    return text


def _analyze_file(rel: str, text: str) -> list[Web3Lead]:
    leads: list[Web3Lead] = []
    scan = _blank_comments(text)
    untrusted = bool(_UNTRUSTED.search(scan))

    for m in _TX_CALL.finditer(scan):
        if untrusted:
            leads.append(Web3Lead(
                family="tx-construction",
                severity="high",
                file=rel,
                line=_line_of(text, m.start()),
                snippet=_snippet(text, m.start()),
                reason="a transaction is constructed in a file that reads an untrusted "
                       "source (URL/hash/referrer/postMessage/localStorage/fetch); the "
                       "to/data/value may be attacker-influenced. Coarse signal, not a "
                       "proof of taint.",
                remediation="build the to/data/value from a validated, typed config (allow-list "
                            "the target and calldata), never from a URL/param/response an "
                            "attacker controls.",
            ))

    for m in _ETH_SIGN.finditer(scan):
        leads.append(Web3Lead(
            family="signature-raw-hash",
            severity="medium",
            file=rel,
            line=_line_of(text, m.start()),
            snippet=_snippet(text, m.start()),
            reason="eth_sign signs a raw hash with no human-readable domain; the signature "
                   "is relayable and a phishing page can ask for any digest.",
            remediation="use EIP-712 signTypedData with a domain (name, version, chainId, "
                        "verifyingContract) instead of eth_sign.",
        ))

    for m in _SIGN_TYPED.finditer(scan):
        window = scan[max(0, m.start() - 400): m.start() + 800]
        missing = []
        if not _CHAIN_ID.search(window):
            missing.append("chainId")
        if not _VERIFYING.search(window):
            missing.append("verifyingContract")
        if missing:
            leads.append(Web3Lead(
                family="signature-domain",
                severity="medium",
                file=rel,
                line=_line_of(text, m.start()),
                snippet=_snippet(text, m.start()),
                reason="signTypedData domain near this call omits " + ", ".join(missing) +
                       "; a signature can be replayed on another chain or against another "
                       "contract.",
                remediation="pin domain.chainId and domain.verifyingContract to the intended "
                            "values.",
            ))

    for m in _APPROVE.finditer(scan):
        seg = scan[m.start(): m.start() + 220]
        if _UNBOUNDED.search(seg):
            leads.append(Web3Lead(
                family="approval-unbounded",
                severity="medium",
                file=rel,
                line=_line_of(text, m.start()),
                snippet=_snippet(text, m.start()),
                reason="an approval of an unbounded amount (MaxUint256 / 2**256-1 / -1) lets "
                       "the spender drain the token at any later time.",
                remediation="approve the exact amount needed, or a bounded allowance, and "
                            "reset it.",
            ))
        arg = seg.split("(", 1)[1] if "(" in seg else ""
        spender = arg.split(",", 1)[0].strip() if "," in arg else ""
        literal = (
            not spender
            or spender.startswith("'")
            or spender.startswith('"')
            or (spender.startswith("0x") and len(spender) >= 42)
        )
        if spender and not literal and untrusted:
            leads.append(Web3Lead(
                family="approval-spender-variable",
                severity="high",
                file=rel,
                line=_line_of(text, m.start()),
                snippet=_snippet(text, m.start()),
                reason="the spender of an approval is not a literal and the file reads an "
                       "untrusted source; an attacker may choose who can spend the allowance.",
                remediation="hardcode the spender (an allow-listed router) or validate it "
                            "against a typed allow-list before approving.",
            ))

    return leads


def analyze_tree(root: str | Path) -> Web3Report:
    rootp = Path(root)
    if not rootp.exists():
        raise FileNotFoundError(f"web3: no such path: {root}")
    files, skipped = _walk(rootp)
    leads: list[Web3Lead] = []
    read = 0
    for f in files:
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        read += 1
        leads.extend(_analyze_file(str(f.relative_to(rootp)), text))
    return Web3Report(root=str(rootp), files_read=read, files_skipped=skipped, leads=leads)


def render_text(report: Web3Report) -> str:
    lines = [
        f"web3: {report.root}",
        f"  files read: {report.files_read}   skipped: {report.files_skipped}",
        f"  verdict: {report.verdict()}",
    ]
    if report.leads:
        fam = report.by_family()
        lines.append("  families: " + ", ".join(f"{k}={v}" for k, v in sorted(fam.items())))
        for lead in report.leads:
            lines.append(f"  [{lead.severity}] {lead.family} {lead.file}:{lead.line}")
            lines.append(f"      {lead.snippet}")
            lines.append(f"      reason: {lead.reason}")
            lines.append(f"      fix: {lead.remediation}")
    else:
        lines.append("  no lead in the read surface -- this is not a safety proof")
    lines.append("  note: a lead is never a finding; the guarded twin must stay clean.")
    return "\n".join(lines)


__all__ = ["Web3Lead", "Web3Report", "analyze_tree", "render_text"]
