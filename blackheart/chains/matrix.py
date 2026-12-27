"""Each chain has its own bug types; business logic is the same everywhere.

A three-year hunt across Stellar, TON, Aptos, Sui, EVM and Solana teaches one
thing that a single-ecosystem tool cannot: the *business-logic* classes repeat
everywhere -- share accounting, reward debt, ordering, authorization -- but each
chain adds a primitive class of its own, because each chain has a different
execution model:

  * EVM: delegatecall into foreign storage, `tx.origin`, unchecked `ecrecover`.
  * Solana: an `AccountInfo` nobody checked the owner of, a signer nobody
    required, an arbitrary CPI target.
  * TON: an asynchronous `recv_internal` with no sender check, a `load_data`
    with no null check.
  * Cosmos: a `MsgServer` handler with no signer, an unbounded prefix iterator.
  * Aptos: a `public entry fun` with no `&signer`, a copyable capability.
  * Sui: an entry function that trusts a shared object, an object id taken from
    the caller instead of the transaction sender.
  * Stellar/Soroban: a storage write with no `require_auth`, storage with no TTL
    extension, `env.invoker()` used as authorization.

**The critical bug is the product of the two.** A missing owner check is a
medium; a missing owner check on the path that moves rewards is a critical. This
module finds both halves, in the same file, and reports the compound as a lead.

Honesty rules, enforced here:

  * A chain-specific hit is a **lead**, never a finding; a compound is a
    *candidate*, never a confirmed critical.
  * A chain rule only applies to a file that actually belongs to that chain; a
    file whose chain cannot be identified is counted as unattributed, never
    guessed.
  * A control present in the file suppresses the primitive lead (the rule is a
    detector, not a keyword grep).
  * Same-file co-occurrence is **not** proof that the two share an execution
    path. The compound lead says exactly that, and names the question to answer.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..scan.engine import EXTENSIONS, EXCLUDE_DIRS, SKIP_ROLES, scan_text

#: Value-moving business-logic categories. A chain primitive that co-occurs with
#: one of these in the same file is the "critical" shape the lesson names.
BUSINESS_CATEGORIES = frozenset({
    "asset-theft", "accounting-manipulation", "unbacked-debt",
    "reward-manipulation", "liquidation-bypass", "governance-manipulation",
    "slippage-manipulation", "silent-transfer-failure", "rounding-precision",
    "oracle-manipulation",
})

#: How each chain is recognised from a file (content, not just extension).
_CHAIN_SIGNALS: dict[str, re.Pattern] = {
    "evm": re.compile(r"\bpragma solidity\b|\bcontract\s+\w+|\bdef\s+\w+\s*\(",
                      re.IGNORECASE),
    "solana": re.compile(r"anchor_lang|solana_program|#\[program\]|#\[derive\(Accounts",
                         re.IGNORECASE),
    "ton": re.compile(r"recv_internal|recv_external|\.tact\b|message\s*\(",
                      re.IGNORECASE),
    "cosmos": re.compile(r"cosmos-sdk|cosmossdk\.io|sdk\.Msg|MsgServer|storetypes|"
                         r"codec\.MsgServer", re.IGNORECASE),
    "aptos": re.compile(r"\baptos_std\b|\b0x1::|\baptos_framework\b", re.IGNORECASE),
    "sui": re.compile(r"\bsui::|\bsui_system\b|\bTxContext\b", re.IGNORECASE),
    "stellar": re.compile(r"soroban_sdk|#\[contractimpl\]|#\[contract\]|"
                          r"env\.storage\(\)", re.IGNORECASE),
}

#: Extension -> the chains that extension can carry. A chain signal still has to
#: match the file, so a plain `.rs` file is not automatically Solana or Stellar.
_EXT_CHAINS: dict[str, tuple[str, ...]] = {
    ".sol": ("evm",), ".vy": ("evm",), ".vyi": ("evm",),
    ".rs": ("solana", "stellar"),
    ".fc": ("ton",), ".func": ("ton",), ".tact": ("ton",), ".tolk": ("ton",),
    ".go": ("cosmos",),
    ".move": ("aptos", "sui"),
}


@dataclass(frozen=True)
class ChainRule:
    """One chain-specific primitive, the control that would suppress it, and the
    business-logic categories whose co-occurrence makes it critical."""

    chain: str
    key: str
    primitive: str
    category: str
    severity: str
    pattern: re.Pattern
    control: re.Pattern
    rationale: str
    question: str


@dataclass(frozen=True)
class ChainLead:
    chain: str
    rule: str
    primitive: str
    category: str
    severity: str
    path: str
    line: int
    evidence: str
    rationale: str
    question: str

    def as_dict(self) -> dict:
        return {
            "chain": self.chain,
            "rule": self.rule,
            "primitive": self.primitive,
            "category": self.category,
            "severity": self.severity,
            "location": f"{self.path}:{self.line}",
            "evidence": self.evidence,
            "rationale": self.rationale,
            "question": self.question,
        }


@dataclass(frozen=True)
class CompoundLead:
    """A chain primitive and a value-moving business flag in the same file."""

    chain: str
    chain_rule: str
    primitive: str
    business_rule: str
    business_category: str
    path: str
    chain_line: int
    business_line: int
    question: str

    def as_dict(self) -> dict:
        return {
            "chain": self.chain,
            "chain_rule": self.chain_rule,
            "primitive": self.primitive,
            "business_rule": self.business_rule,
            "business_category": self.business_category,
            "location": f"{self.path}:{self.chain_line}",
            "business_location": f"{self.path}:{self.business_line}",
            "question": self.question,
        }


def _r(chain: str, key: str, primitive: str, category: str, severity: str,
       pattern: str, control: str, rationale: str, question: str) -> ChainRule:
    return ChainRule(chain=chain, key=key, primitive=primitive, category=category,
                     severity=severity, pattern=re.compile(pattern, re.IGNORECASE),
                     control=re.compile(control, re.IGNORECASE),
                     rationale=rationale, question=question)


RULES: tuple[ChainRule, ...] = (
    # -- EVM ---------------------------------------------------------------- #
    _r("evm", "evm-delegatecall-untrusted", "delegatecall into a non-immutable target",
       "privilege-escalation", "high",
       r"\.delegatecall\s*\(", r"immutable\s+address|onlyOwner|onlyAdmin|onlyRole",
       "A delegatecall into a target an attacker can influence writes the "
       "target's code into this contract's storage.",
       "Can an attacker choose the delegatecall target or its calldata?"),
    _r("evm", "evm-unchecked-ecrecover", "ecrecover with no zero-address check",
       "signature-bypass", "high",
       r"\becrecover\s*\(", r"!=\s*address\s*\(\s*0\s*\)|==\s*address\s*\(\s*0\s*\)",
       "ecrecover returns address(0) for an invalid signature; a verifier that "
       "does not reject it accepts a forged authorization.",
       "Does this path reject address(0) from ecrecover?"),
    _r("evm", "evm-tx-origin-authorization", "tx.origin used for authorization",
       "auth-bypass", "medium",
       r"\btx\.origin\b", r"msg\.sender\s*==\s*tx\.origin",
       "tx.origin is the transaction's origin, not the caller; a phishing "
       "contract can relay the call on the victim's behalf.",
       "Can an attacker relay a call through a victim so tx.origin passes?"),
    # -- Solana ------------------------------------------------------------- #
    _r("solana", "solana-account-owner-unchecked",
       "AccountInfo whose owner is never checked", "auth-bypass", "high",
       r"\bAccountInfo\b|\bUncheckedAccount\b",
       r"owner\s*==|has_one\s*=|constraint\s*=|\.owner\s*==|check_owner",
       "Solana does not type-check an account's owner for a plain AccountInfo; "
       "without a check the attacker supplies an account they control.",
       "Is this account's owner verified against the expected program?"),
    _r("solana", "solana-signer-not-required", "authority account not a Signer",
       "auth-bypass", "high",
       r"\bAccountInfo\b", r"Signer<|is_signer|signer\s*:",
       "An authority passed as AccountInfo need not have signed; without a "
       "Signer type or is_signer check any caller can act as the authority.",
       "Must the authority account sign this instruction?"),
    _r("solana", "solana-arbitrary-cpi", "CPI target not pinned",
       "cross-contract", "high",
       r"\binvoke_signed\s*\(|\binvoke\s*\(",
       r"program_id\s*==|check_id|declare_id!|\.key\s*==|ID\b",
       "An invoke whose program id comes from an account lets the attacker "
       "substitute a program that does what they want.",
       "Is the CPI program id checked against a known address?"),
    # -- TON ---------------------------------------------------------------- #
    _r("ton", "ton-recv-internal-no-sender",
       "recv_internal with no sender check", "auth-bypass", "high",
       r"\brecv_internal\b",
       r"equal_slices\s*\(\s*sender|sender_address|parse_std_addr|force_chain",
       "recv_internal accepts a message from anyone; a handler that never "
       "checks the sender lets any address drive a privileged path.",
       "Does this handler check that the sender is the expected address?"),
    _r("ton", "ton-load-data-unchecked", "load_data with no null check",
       "state-inconsistency", "medium",
       r"\bload_data\s*\(\s*\)", r"null\?|ifnull|throw_unless|throw_if",
       "load_data returns null for an uninitialised contract; a path that "
       "dereferences it without a check throws or reads a zero state.",
       "Can an uninitialised contract reach this load_data and what does it do?"),
    # -- Cosmos ------------------------------------------------------------- #
    _r("cosmos", "cosmos-msgserver-no-signer",
       "MsgServer handler with no signer check", "auth-bypass", "high",
       r"MsgServer\)\s*\w+|func\s*\([^)]*\)\s*Handle\w*\s*\(",
       r"GetSigners|GetSigner|msg\.Creator|msg\.Sender|ValidateBasic",
       "A message handler that never reads its signer acts on behalf of nobody "
       "in particular; the authorization is whatever the keeper assumes.",
       "Which signer authorizes this message, and is it checked?"),
    _r("cosmos", "cosmos-unbounded-iterator", "unbounded prefix iteration",
       "denial-of-service", "medium",
       r"IterateAll|PrefixIterator|KVStorePrefixIterator",
       r"Limit|limit|break|MaxEntries",
       "An iterator over an attacker-growable key space can exceed the block "
       "gas limit and halt the chain's ability to process the message.",
       "Can an attacker grow the iterated key space without bound?"),
    # -- Aptos -------------------------------------------------------------- #
    _r("aptos", "aptos-entry-no-signer",
       "public entry fun with no &signer", "auth-bypass", "high",
       r"\bpublic\s+entry\s+fun\b", r"&signer|signer::|Signer\b",
       "A public entry function without a signer argument has no authenticated "
       "caller; it must authorize on something else, or nothing.",
       "What authorizes this entry function, if not a signer?"),
    _r("aptos", "aptos-copyable-capability",
       "capability struct that is copyable", "privilege-escalation", "high",
       r"struct\s+\w+\s+has\s+[^;{]*\bcopy\b", r"\bphantom\b",
       "A capability that `copy` allows is duplicated by anyone holding it, so "
       "one grant becomes unlimited grants.",
       "Can a holder of this capability copy it and grant themselves more?"),
    # -- Sui ---------------------------------------------------------------- #
    _r("sui", "sui-entry-no-sender",
       "entry function that never reads the transaction sender",
       "auth-bypass", "high",
       r"\bpublic\s+entry\s+fun\b", r"tx_context::sender|ctx\.sender|sender\s*\(",
       "Without reading the transaction sender, an entry function cannot tell "
       "who called it and authorizes on the caller's say-so.",
       "Does this entry function authorize on tx_context::sender?"),
    _r("sui", "sui-object-id-trust",
       "authorization on a caller-supplied object id", "auth-bypass", "high",
       r"object::id\s*\(", r"tx_context::sender|ctx\.sender",
       "An object id passed as an argument is chosen by the caller; using it as "
       "the identity lets the attacker name any object they like.",
       "Is ownership checked against the sender, not an id the caller supplied?"),
    # -- Stellar / Soroban -------------------------------------------------- #
    _r("stellar", "stellar-missing-require-auth",
       "storage write with no require_auth", "auth-bypass", "critical",
       r"env\.storage\s*\(\s*\)",
       r"require_auth|require_auth_for_args",
       "Soroban authorizes nothing by default; a storage write with no "
       "require_auth can be performed by any invoker.",
       "Which address must authorize this storage write, and is it required?"),
    _r("stellar", "stellar-storage-no-ttl",
       "persistent storage with no TTL extension", "denial-of-service", "medium",
       r"\.persistent\s*\(\s*\)\.set|\.instance\s*\(\s*\)\.set|\.temporary\s*\(\s*\)\.set",
       r"extend_ttl",
       "Soroban persistent entries expire; without extend_ttl a live contract's "
       "state is archived and its functions stop working.",
       "Can this entry expire and brick the contract's state?"),
    _r("stellar", "stellar-invoker-as-auth",
       "env.invoker() used as authorization", "auth-bypass", "high",
       r"env\.invoker\s*\(", r"require_auth",
       "env.invoker() is the immediate caller, which can be an attacker's "
       "contract; using it as the identity trusts whoever calls next.",
       "Is env.invoker() the real owner, or just the last contract in the chain?"),
)


@dataclass
class ChainReport:
    root: str
    chains_detected: list[str] = field(default_factory=list)
    files_seen: int = 0
    files_attributed: int = 0
    files_unattributed: int = 0
    chain_leads: list[ChainLead] = field(default_factory=list)
    compound_leads: list[CompoundLead] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if self.compound_leads:
            return "COMPOUND_LEADS"
        if self.chain_leads:
            return "CHAIN_LEADS"
        return "NO_LEADS_IN_SCOPE"

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "verdict": self.verdict,
            "chains_detected": list(self.chains_detected),
            "files_seen": self.files_seen,
            "files_attributed": self.files_attributed,
            "files_unattributed": self.files_unattributed,
            "chain_lead_count": len(self.chain_leads),
            "compound_lead_count": len(self.compound_leads),
            "chain_leads": [lead.as_dict() for lead in self.chain_leads],
            "compound_leads": [lead.as_dict() for lead in self.compound_leads],
            "note": (
                "A chain lead is a primitive shape; a compound lead says a "
                "value-moving business flag appears in the same file. Same-file "
                "co-occurrence is not proof the two share an execution path -- it "
                "is the question to answer next. NO_LEADS_IN_SCOPE is not clean."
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
            if path.suffix.lower() in _EXT_CHAINS:
                yield path


def _chains_for(path: Path, text: str) -> list[str]:
    chains = []
    for chain in _EXT_CHAINS.get(path.suffix.lower(), ()):
        if _CHAIN_SIGNALS[chain].search(text):
            chains.append(chain)
    return chains


def chains_for(path: str | Path, text: str) -> list[str]:
    """The chains a file belongs to, from its extension *and* its content.

    A file whose chain cannot be identified returns ``[]`` -- unattributed, never
    guessed. Public so a digest and the matrix agree on attribution.
    """
    return _chains_for(Path(path), text)


def scan_chains(root: str | Path) -> ChainReport:
    """Scan ``root`` for chain-specific primitives and their compound shape."""
    root = Path(root).expanduser()
    report = ChainReport(root=str(root))
    seen_chains: set[str] = set()
    for path in _iter_code_files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        report.files_seen += 1
        chains = _chains_for(path, text)
        if not chains:
            report.files_unattributed += 1
            continue
        report.files_attributed += 1
        seen_chains.update(chains)

        chain_hits: list[ChainLead] = []
        for rule in RULES:
            if rule.chain not in chains or rule.control.search(text):
                continue
            for number, line in enumerate(text.splitlines(), start=1):
                if not rule.pattern.search(line):
                    continue
                chain_hits.append(ChainLead(
                    chain=rule.chain, rule=rule.key, primitive=rule.primitive,
                    category=rule.category, severity=rule.severity,
                    path=str(path), line=number, evidence=line.strip()[:200],
                    rationale=rule.rationale, question=rule.question,
                ))
                break
        report.chain_leads.extend(chain_hits)
        if not chain_hits:
            continue

        language = EXTENSIONS.get(path.suffix.lower(), "")
        business = [flag for flag in scan_text(text, path, language)
                    if flag.category in BUSINESS_CATEGORIES] if language else []
        if not business:
            continue
        for hit in chain_hits:
            for flag in business:
                report.compound_leads.append(CompoundLead(
                    chain=hit.chain, chain_rule=hit.rule, primitive=hit.primitive,
                    business_rule=flag.rule, business_category=flag.category,
                    path=str(path), chain_line=hit.line, business_line=flag.line,
                    question=(
                        f"Does the {hit.primitive} reach the "
                        f"{flag.category} path in this file, and does the "
                        f"combination move value?"),
                ))
    report.chains_detected = sorted(seen_chains)
    return report


def render(report: ChainReport) -> str:
    lines = [
        f"chain bug-class matrix: {report.root}",
        f"chains detected: {', '.join(report.chains_detected) or 'none'}",
        f"chain-eligible files: {report.files_seen} seen, "
        f"{report.files_attributed} attributed to a chain, "
        f"{report.files_unattributed} unattributed (not guessed)",
    ]
    for lead in report.compound_leads:
        lines.append(
            f"  [COMPOUND] {lead.chain:7} {lead.primitive} + "
            f"{lead.business_category} ({lead.business_rule})\n"
            f"      {lead.path}:{lead.chain_line}\n      {lead.question}")
    reported = {(c.chain_rule, c.path, c.chain_line) for c in report.compound_leads}
    for chain_lead in report.chain_leads:
        if (chain_lead.rule, chain_lead.path, chain_lead.line) in reported:
            continue
        lines.append(
            f"  [{chain_lead.severity.upper():8}] {chain_lead.chain:7} "
            f"{chain_lead.rule} {chain_lead.path}:{chain_lead.line}\n"
            f"      {chain_lead.rationale}\n      question: {chain_lead.question}")
    if not report.chain_leads:
        lines.append(
            "  NO_LEADS_IN_SCOPE: no chain-specific shape matched in an attributed "
            "file. This is not a clean bill of health.")
    else:
        lines.append(
            f"\n{len(report.chain_leads)} chain lead(s), "
            f"{len(report.compound_leads)} compound candidate(s). A lead is a "
            "shape; a compound is a candidate, not a confirmed critical.")
    return "\n".join(lines)


def to_json(report: ChainReport) -> str:
    return json.dumps(report.to_dict(), indent=2)
