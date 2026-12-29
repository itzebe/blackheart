"""Read attack tactics out of public documents, deterministically.

The input is text a human can re-fetch: a registry entry, an audit report, a
disclosure index. The output is a :class:`~blackheart.tactics.model.Tactic` only
when the text actually carries a mechanism, a distinctive signal and a class the
engine can execute; anything weaker is recorded as what it is.

There is no model call here and no guesswork: the vocabulary is fixed, the
mapping from words to objective categories is declared, and a document that
yields nothing yields nothing -- ``[]``, never a fabricated tactic.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Optional

from .model import Provenance, Tactic, make_tactic

#: Words that name a mechanism -> the objective category that models it. A word
#: absent from this table maps to nothing, and the tactic stays UNMAPPED.
CATEGORY_HINTS: tuple[tuple[str, str], ...] = (
    # The industry's own phrasing, from a live incident feed (~1.4k dated
    # records, `lessons incidents`). Each is multi-word and precedes the generic
    # token it would otherwise be swallowed by ("arithmetic error" before
    # "error", "approval abuse" before "transfer"), so a technique the world
    # actually uses reaches the class that models it instead of a blank.
    ("share accounting", "accounting-manipulation"),
    ("fee accounting", "accounting-manipulation"),
    ("key stored", "info-disclosure"),
    ("decimal miscalculation", "decimals-mismatch"),
    ("decimal", "decimals-mismatch"),
    ("funding rate", "accounting-manipulation"),
    ("spoofed event", "replay-forgery"),
    ("misappropriation", "asset-theft"),
    ("hash collision", "signature-bypass"),
    ("borrow", "unbacked-debt"),
    ("redeem", "asset-theft"),
    ("staking", "reward-manipulation"),
    ("proof verifier", "signature-bypass"),
    ("swap logic", "slippage-manipulation"),
    ("arithmetic error", "accounting-manipulation"),
    ("approval abuse", "replay-forgery"),
    ("forged proof", "cross-chain-replay"),
    ("malicious proposal", "governance-manipulation"),
    ("donation attack", "slippage-manipulation"),
    ("deposit logic", "accounting-manipulation"),
    ("risk parameter", "liquidation-bypass"),
    ("caller impersonation", "auth-bypass"),
    ("input validation", "accounting-manipulation"),
    ("reentran", "callback-reentrancy"),
    ("re-entran", "callback-reentrancy"),
    ("delegatecall", "storage-collision"),
    ("storage collision", "storage-collision"),
    ("proxy", "storage-collision"),
    ("selfdestruct", "denial-of-service"),
    ("denial of service", "denial-of-service"),
    ("grief", "denial-of-service"),
    ("overflow", "accounting-manipulation"),
    ("underflow", "accounting-manipulation"),
    ("rounding", "rounding-precision"),
    ("precision", "rounding-precision"),
    ("oracle", "oracle-manipulation"),
    ("price manipulat", "oracle-manipulation"),
    ("sandwich", "slippage-manipulation"),
    ("slippage", "slippage-manipulation"),
    ("front-run", "ordering-timing"),
    ("frontrun", "ordering-timing"),
    ("timing", "ordering-timing"),
    ("race condition", "ordering-timing"),
    ("access control", "access-control"),
    ("authorization", "auth-bypass"),
    ("authorisation", "auth-bypass"),
    ("authentication", "auth-bypass"),
    ("privilege", "privilege-escalation"),
    ("owner", "access-control"),
    ("signature", "signature-bypass"),
    ("ecrecover", "signature-bypass"),
    ("replay", "replay-forgery"),
    ("nonce", "replay-forgery"),
    ("cross-chain", "cross-chain-replay"),
    ("bridge", "cross-chain-replay"),
    ("governance", "governance-manipulation"),
    ("voting", "governance-manipulation"),
    ("reward", "reward-manipulation"),
    ("dividend", "reward-manipulation"),
    ("transfer", "silent-transfer-failure"),
    ("erc20", "silent-transfer-failure"),
    ("fee-on-transfer", "silent-transfer-failure"),
    ("decimals", "decimals-mismatch"),
    ("liquidation", "liquidation-bypass"),
    ("collateral", "unbacked-debt"),
    ("debt", "unbacked-debt"),
    ("mint", "unbacked-debt"),
    ("withdraw", "asset-theft"),
    ("drain", "asset-theft"),
    ("steal", "asset-theft"),
    ("theft", "asset-theft"),
    ("randomness", "ordering-timing"),
    ("timestamp", "ordering-timing"),
    ("inconsistent state", "state-inconsistency"),
    ("state update", "state-inconsistency"),
    ("initialize", "state-inconsistency"),
    ("uninitialized", "state-inconsistency"),
    ("return value", "state-inconsistency"),
    ("cross-contract", "cross-contract"),
    ("external call", "cross-contract"),
    ("external protocol", "cross-protocol-trust"),
    ("trusts the", "cross-protocol-trust"),
    ("oracle staleness", "oracle-manipulation"),
    ("stale price", "oracle-manipulation"),
    ("disclosure", "info-disclosure"),
    ("leak", "info-disclosure"),
    ("cors", "cors-credential-leak"),
    ("audience", "token-audience-confusion"),
    ("granted scope", "mcp-scope-overreach"),
    ("oauth scope", "mcp-scope-overreach"),
    ("consent", "mcp-consent-bypass"),
    ("tenant", "mcp-cross-tenant-disclosure"),
    # Chain-specific primitives: the same authorization idea in each execution
    # model. Multi-word only -- a short token would match inside other words.
    ("signer check", "auth-bypass"),
    ("missing signer", "auth-bypass"),
    ("signer validation", "auth-bypass"),
    ("owner check", "access-control"),
    ("account owner", "access-control"),
    ("unchecked account", "access-control"),
    ("arbitrary cpi", "cross-protocol-trust"),
    ("cross-program invocation", "cross-protocol-trust"),
    ("require_auth", "auth-bypass"),
    ("time to live", "denial-of-service"),
    ("storage ttl", "denial-of-service"),
    ("copyable capability", "privilege-escalation"),
    ("public entry fun", "auth-bypass"),
)

FAMILY_HINTS: tuple[tuple[str, str], ...] = (
    ("reentran", "state_machine"),
    ("order", "state_machine"),
    ("race", "state_machine"),
    ("timing", "state_machine"),
    ("initializ", "state_machine"),
    ("governance", "state_machine"),
    ("oracle", "market"),
    ("price", "market"),
    ("slippage", "market"),
    ("sandwich", "market"),
    ("liquidation", "market"),
    ("rounding", "accounting"),
    ("overflow", "accounting"),
    ("underflow", "accounting"),
    ("decimal", "accounting"),
    ("reward", "accounting"),
    ("transfer", "accounting"),
    ("debt", "accounting"),
    ("collateral", "accounting"),
    ("access", "authorization"),
    ("auth", "authorization"),
    ("owner", "authorization"),
    ("privilege", "authorization"),
    ("signature", "authorization"),
    ("replay", "authorization"),
    ("signer", "authorization"),
    ("capability", "authorization"),
    ("cpi", "authorization"),
)

#: A signal must be a *code-shaped* token, so a generic English word never
#: carries a tactic on its own. This table is the mechanism's fingerprint in
#: source: the tokens a class leaves behind, declared once per category.
MECHANISM_SIGNALS: dict[str, tuple[str, ...]] = {
    "callback-reentrancy": (".call", ".delegatecall", ".send", "receive()"),
    "storage-collision": ("delegatecall", "sstore", "assembly"),
    "accounting-manipulation": ("unchecked", "+=", "-="),
    "rounding-precision": ("mulDiv", "scale", "1e18"),
    "oracle-manipulation": ("getReserves", "slot0", "latestRoundData", "price"),
    "slippage-manipulation": ("amountOutMin", "getAmountOut", "swap"),
    "ordering-timing": ("block.timestamp", "block.number", "deadline"),
    "access-control": ("onlyOwner", "msg.sender"),
    "auth-bypass": ("tx.origin", "msg.sender"),
    "privilege-escalation": ("grantRole", "_roles", "owner ="),
    "signature-bypass": ("ecrecover", "isValidSignature", "v, r, s"),
    "replay-forgery": ("nonce", "chainId"),
    "cross-chain-replay": ("lzReceive", "onMessage", "endpoint"),
    "governance-manipulation": ("getVotes", "balanceOf", "propose"),
    "reward-manipulation": ("rewardPerToken", "accrued", "claim"),
    "silent-transfer-failure": ("transfer(", "transferFrom(", "safeTransfer"),
    "decimals-mismatch": ("decimals", "10 **"),
    "liquidation-bypass": ("liquidate", "healthFactor", "closeFactor"),
    "unbacked-debt": ("mint", "borrow", "totalDebt"),
    "asset-theft": ("withdraw", "redeem", "transfer("),
    "state-inconsistency": ("initialize", "return"),
    "info-disclosure": ("private", "internal", "public"),
    "denial-of-service": ("selfdestruct", "revert"),
    "cross-contract": (".call", "interface", "external"),
    "cross-protocol-trust": ("flashLoan", "oracle", "callback"),
    "cors-credential-leak": ("Access-Control-Allow-Origin", "credentials"),
    "token-audience-confusion": ('"aud"', '"iss"', "audience"),
    "mcp-cross-tenant-disclosure": ("tenant", "tools/call"),
    "mcp-scope-overreach": ("scope", "tools/call"),
    "mcp-consent-bypass": ("consent", "redirect_uri"),
}

_CODE_SPAN = re.compile(r"`{1,3}([^`\n]{3,200})`{1,3}")
_HEADING = re.compile(r"^#{2,4}\s+(?:\[?([A-Z]-?\d+)\]?[:\s-]+)?(.{3,120})$", re.M)
_BULLET = re.compile(r"^\s*[-*]\s+(.{4,200})$", re.M)
_SENTENCE = re.compile(r"[^.!?\n]{20,300}[.!?]")

MAX_SIGNALS = 8


def _hint_span(text: str, needle: str) -> int:
    """Where a hint starts, but never inside a longer word.

    ``privilege`` must not match ``unprivileged``: a finding about an
    unprivileged actor is the opposite of privilege escalation. The start-only
    boundary keeps intentional stems (``reentran``, ``front-run``) working.
    """
    match = re.search(r"(?<![a-z0-9])" + re.escape(needle), text.lower())
    return match.start() if match else -1


def _pick(text: str, table: Iterable[tuple[str, str]], default: str = "") -> str:
    for needle, value in table:
        if _hint_span(text, needle) >= 0:
            return value
    return default


def category_for(text: str) -> str:
    """The modelled category a piece of prose maps onto, or ``""``."""
    from ..objectives import _OBJECTIVE_CATALOG

    candidate = _pick(text, CATEGORY_HINTS)
    if candidate and candidate in _OBJECTIVE_CATALOG:
        return candidate
    return ""


def family_for(text: str) -> str:
    return _pick(text, FAMILY_HINTS, default="fund_release")


_CALL_TOKEN = re.compile(r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)\(")


def signals_for(text: str, category: str = "",
                *, include_calls: bool = False) -> tuple[str, ...]:
    """The tokens a target must contain for this mechanism to be present.

    Two sources, both deterministic: the category's declared fingerprint (the
    tokens the class leaves in source), and identifiers written in inline code
    spans. A token that does not appear in the document is not a signal, and a
    generic English word is never one.

    ``include_calls`` also reads call-shaped prose (``handleProofResult(...)``)
    that a finding write-up names without wrapping in backticks. It is opt-in so
    the catalogue and incident readers keep their narrower rule.
    """
    out: list[str] = []
    for token in MECHANISM_SIGNALS.get(category, ()):
        if token in text and token not in out:
            out.append(token)
    # A member access or a call written in the document is a signal; a bare
    # local variable name is not, because it would never match another target.
    for match in _CODE_SPAN.finditer(text):
        token = match.group(1).strip().split("\n")[0].strip()
        if not re.match(r"^[A-Za-z_][\w.]*(\(\))?$", token):
            continue
        if "." not in token and "(" not in token:
            continue
        if len(token) < 4 or len(token) > 40:
            continue
        if token not in out:
            out.append(token)
        if len(out) >= MAX_SIGNALS:
            break
    if include_calls and len(out) < MAX_SIGNALS:
        for match in _CALL_TOKEN.finditer(text):
            token = match.group(1)
            if len(token) < 4 or len(token) > 40 or token in out:
                continue
            if token.lower() in {"function", "if", "for", "while", "require",
                                 "return", "emit"}:
                continue
            out.append(token)
            if len(out) >= MAX_SIGNALS:
                break
    return tuple(out)


def _first_sentence(text: str) -> str:
    for match in _SENTENCE.finditer(text):
        sentence = " ".join(match.group(0).split())
        if len(sentence) >= 40:
            return sentence
    return " ".join(text.split())[:240]


def from_registry_entry(entry_id: str, title: str, body: str, *,
                        source: str, url: str = "", retrieved_at: str = "",
                        commit: str = "") -> Optional[Tactic]:
    """One registry entry (SWC-shaped: a title and a prose body) -> one tactic."""
    text = f"{title}\n{body}"
    category = category_for(text)
    signals = signals_for(body, category)
    mechanism = _first_sentence(body) or title
    if not mechanism:
        return None
    return make_tactic(
        name=f"{entry_id} {title}".strip(),
        family=family_for(text),
        mechanism=mechanism,
        provenance=Provenance.of(source, text, url=url, retrieved_at=retrieved_at,
                                 commit=commit),
        category=category,
        signals=signals,
        probe=(f"run the {category} model on the target" if category else ""),
        evidence="the certified witness and the guarded twin's rejection",
        limitations=(
            "read from the entry's prose: a mechanism the text does not spell out "
            "is not captured, and a class with no modelled pair stays UNMAPPED"
        ),
        ident=f"registry-{entry_id.lower()}",
    )


def from_markdown(text: str, *, source: str, url: str = "", retrieved_at: str = "",
                  commit: str = "") -> list[Tactic]:
    """Audit-report-shaped markdown: one tactic per ``## [H-01] Title`` section."""
    headings = list(_HEADING.finditer(text))
    if not headings:
        return []
    out: list[Tactic] = []
    for index, heading in enumerate(headings):
        start = heading.end()
        end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
        body = text[start:end].strip()
        if len(body) < 40:
            continue
        label = (heading.group(1) or "").strip()
        title = heading.group(2).strip()
        category = category_for(f"{title}\n{body}")
        signals = signals_for(body, category)
        if not category or not signals:
            # A section with no modelled class or no code-shaped signal is not a
            # tactic yet; recording it would be a rumour with a heading.
            continue
        out.append(make_tactic(
            name=f"{label} {title}".strip(),
            family=family_for(f"{title}\n{body}"),
            mechanism=_first_sentence(body),
            provenance=Provenance.of(source, f"{title}\n{body}", url=url,
                                     retrieved_at=retrieved_at, commit=commit),
            category=category,
            signals=signals,
            probe=f"run the {category} model on the target",
            evidence="the certified witness and the guarded twin's rejection",
            limitations="read from the report's prose and code spans",
            ident=f"report-{label.lower() or index}",
        ))
    return out


_FINDING_SLUG = re.compile(r"[^a-z0-9]+")
_FINDING_TITLE = re.compile(r"^#\s+(.{5,200})$", re.M)
_SEVERITY = re.compile(r"^(critical|high|medium|low|informational|info)$", re.I)


def from_finding(text: str, *, source: str, url: str = "",
                 retrieved_at: str = "", commit: str = "") -> list[Tactic]:
    """One audit-finding write-up -> one tactic, with its severity in the name.

    A contest finding is a title, a severity and sections (summary, root cause,
    impact, mitigation). It carries both a mechanism and the calls it names, so
    it is closer to a registry entry than to an incident index. A finding with no
    code-shaped signal yields nothing: a title alone is not a usable tactic.
    """
    heading = _FINDING_TITLE.search(text)
    if heading:
        title = heading.group(1).strip()
    else:
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if not lines:
            return []
        title = lines[0].lstrip("# ").strip()
    severity = ""
    for line in text.splitlines():
        candidate = line.strip()
        if _SEVERITY.match(candidate):
            severity = candidate.title()
            break
    category = category_for(f"{title}\n{text}")
    signals = signals_for(text, category, include_calls=True)
    if not signals:
        return []
    return [make_tactic(
        name=f"{severity + ' ' if severity else ''}{title}".strip(),
        family=family_for(f"{title}\n{text}"),
        mechanism=(_first_sentence(text) or title),
        provenance=Provenance.of(source, f"{title}\n{text}", url=url,
                                 retrieved_at=retrieved_at, commit=commit),
        category=category,
        signals=signals,
        probe=(f"run the {category} model on the target" if category else ""),
        evidence="the certified witness and the guarded twin's rejection",
        limitations=("read from an audit finding's prose: it names a mechanism and "
                     "the calls involved, not the target's exact calldata"),
        ident=f"audit-{_FINDING_SLUG.sub('-', source.rsplit('/', 1)[-1].lower())[:32]}"
              f"-{_FINDING_SLUG.sub('-', title.lower())[:40]}",
    )]


_AUDIT_ISSUE = re.compile(
    r"^#\s+Issue\s+([CHML])-(\d+)\s*:\s*(.{5,200})$", re.M | re.I)
_AUDIT_SEVERITY = {"C": "Critical", "H": "High", "M": "Medium", "L": "Low"}


def from_audit_report(text: str, *, source: str, url: str = "",
                      retrieved_at: str = "", commit: str = "",
                      limit: int = 24) -> list[Tactic]:
    """A public contest report (``# Issue H-1: ...`` sections) -> tactics.

    This is the shape Sherlock's API returns: one document with every judged
    issue, each carrying a summary, root cause, attack path and impact. It is
    richer than a judging repository's files (one request instead of a tree plus
    N raw reads) and it is the source of the classes contests are paying for now.
    """
    headings = list(_AUDIT_ISSUE.finditer(text))
    out: list[Tactic] = []
    for index, heading in enumerate(headings):
        if len(out) >= limit:
            break
        start = heading.end()
        end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
        body = text[start:end].strip()
        if len(body) < 40:
            continue
        severity = _AUDIT_SEVERITY.get(heading.group(1).upper(), "")
        issue = f"{heading.group(1).upper()}-{heading.group(2)}"
        title = heading.group(3).strip()
        category = category_for(f"{title}\n{body}")
        signals = signals_for(body, category, include_calls=True)
        if not signals:
            # A judged issue without a code-shaped signal is not a tactic yet;
            # recording the title alone would add a rumour, not a probe.
            continue
        out.append(make_tactic(
            name=f"{severity} {issue}: {title}",
            family=family_for(f"{title}\n{body}"),
            mechanism=(_first_sentence(body) or title),
            provenance=Provenance.of(
                f"{source}#{issue}", f"{title}\n{body}", url=url,
                retrieved_at=retrieved_at, commit=commit),
            category=category,
            signals=signals,
            probe=(f"run the {category} model on the target" if category else ""),
            evidence="the certified witness and the guarded twin's rejection",
            limitations=("read from a public contest report: it names a mechanism "
                         "and the calls involved, not the target's exact calldata"),
            ident=f"audit-{_FINDING_SLUG.sub('-', source.lower())[-48:]}-{issue.lower()}",
        ))
    return out


def from_catalogue(text: str, *, source: str, url: str = "",
                   retrieved_at: str = "", commit: str = "") -> list[Tactic]:
    """A catalogue of mechanism *names* (a weakness taxonomy) -> usable tactics.

    Here the name is the mechanism, so the category's declared fingerprint
    supplies the signals and the tactic can be matched and probed. A name the
    vocabulary does not recognise stays UNMAPPED.
    """
    out: list[Tactic] = []
    seen: set[str] = set()
    for match in _BULLET.finditer(text):
        line = " ".join(match.group(1).split())
        name = re.split(r"\s+[-–:]\s+", line)[0].strip()
        if not name or len(name) < 4 or name.lower() in seen:
            continue
        seen.add(name.lower())
        category = category_for(f"{name} {line}")
        if not category:
            continue
        # A catalogue names the class, so the class's declared fingerprint is the
        # signal set; the class *is* the mechanism here.
        signals = tuple(MECHANISM_SIGNALS.get(category, ()))[:MAX_SIGNALS]
        if not signals:
            continue
        out.append(make_tactic(
            name=name,
            family=family_for(f"{name} {line}"),
            mechanism=line,
            provenance=Provenance.of(source, line, url=url, retrieved_at=retrieved_at,
                                     commit=commit),
            category=category,
            signals=signals,
            probe=f"run the {category} model on the target",
            evidence="the certified witness and the guarded twin's rejection",
            limitations=(
                "read from a catalogue of names: it carries the class, not a "
                "specific target's shape"
            ),
            ident=f"catalogue-{re.sub(r'[^a-z0-9]+', '-', name.lower())[:40]}",
        ))
    return out


#: An incident index is read from the top (newest first) and bounded, so a
#: 200 KB README does not turn into thousands of records in one command.
MAX_INCIDENT_ROWS = 200

_DATED = re.compile(r"^###\s+(\d{8})\s+([^\n]{2,90})$", re.M)


def from_incident_headings(text: str, *, source: str, url: str = "",
                           retrieved_at: str = "", commit: str = "") -> list[Tactic]:
    """A dated incident index (``### 20261210 Name`` + the write-up) -> tactics.

    Unlike a bare name, a write-up carries the mechanism, so this form can be
    usable: the category comes from the prose and the signals are the class
    fingerprint plus the member accesses the write-up actually names. A write-up
    that names no modelled class stays UNMAPPED -- a lead, never a probe.
    """
    headings = list(_DATED.finditer(text))
    out: list[Tactic] = []
    for index, heading in enumerate(headings):
        start = heading.end()
        end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
        body = " ".join(text[start:end].split())
        if len(body) < 80:
            continue
        date, title = heading.group(1), heading.group(2).strip()
        name = re.split(r"\s+-\s+", title)[0].strip() or title
        category = category_for(f"{title} {body}")
        signals = signals_for(f"{title} {body}", category)
        if not signals:
            signals = tuple(MECHANISM_SIGNALS.get(category, ()))[:MAX_SIGNALS]
        out.append(make_tactic(
            name=f"{name} ({date})",
            family=family_for(f"{title} {body}"),
            mechanism=_first_sentence(body) or title,
            provenance=Provenance.of(source, f"{title}\n{body}", url=url,
                                     retrieved_at=retrieved_at, commit=commit),
            category=category,
            signals=signals,
            probe=f"run the {category} model on the target" if category else "",
            evidence="the certified witness and the guarded twin's rejection",
            limitations=(
                "read from a public write-up's prose: the class it names is what is "
                "learned, not the incident's exact calldata"
            ),
            ident=f"incident-{date}-{re.sub(r'[^a-z0-9]+', '-', name.lower())[:32]}",
        ))
        if len(out) >= MAX_INCIDENT_ROWS:
            break
    return out


_TABLE_ROW = re.compile(r"^\|([^|\n]{2,80})\|([^|\n]{2,200})\|", re.M)
_LINK = re.compile(r"\[([^\]]{2,80})\]\([^)]*\)")


def from_table_catalogue(text: str, *, source: str, url: str = "",
                         retrieved_at: str = "", commit: str = "") -> list[Tactic]:
    """A two-column catalogue (``| [Name](link) | Description |``) -> tactics.

    The catalogue names the class and describes it, so the declared fingerprint
    of that class is the signal set: the class *is* the mechanism here. A row
    whose class is not modelled is skipped, and the count of skipped rows is the
    gap the caller reports.
    """
    out: list[Tactic] = []
    seen: set[str] = set()
    for match in _TABLE_ROW.finditer(text):
        first, description = match.group(1).strip(), match.group(2).strip()
        if set(first) <= {"-", ":", " "}:
            continue
        link = _LINK.search(first)
        name = (link.group(1) if link else first).strip()
        if not name or len(name) < 4 or name.lower() in seen:
            continue
        seen.add(name.lower())
        category = category_for(f"{name} {description}")
        if not category:
            continue
        signals = tuple(MECHANISM_SIGNALS.get(category, ()))[:MAX_SIGNALS]
        if not signals:
            continue
        out.append(make_tactic(
            name=name,
            family=family_for(f"{name} {description}"),
            mechanism=description,
            provenance=Provenance.of(source, f"{name} {description}", url=url,
                                     retrieved_at=retrieved_at, commit=commit),
            category=category,
            signals=signals,
            probe=f"run the {category} model on the target",
            evidence="the certified witness and the guarded twin's rejection",
            limitations=(
                "read from a catalogue: it carries the class, not a specific "
                "target's shape"
            ),
            ident=f"catalogue-{re.sub(r'[^a-z0-9]+', '-', name.lower())[:40]}",
        ))
    return out

_ROW = re.compile(r"^\|\s*([^|]{1,40})\s*\|\s*([^|]{2,80})\s*\|(.*)\|\s*$", re.M)


def from_incident_table(text: str, *, source: str, url: str = "",
                        retrieved_at: str = "", commit: str = "") -> list[Tactic]:
    """A disclosure index (one incident per table row) -> PROPOSED leads.

    A name is not a mechanism. Each row becomes a lead the engine must still
    explain, so it is recorded as ``PROPOSED`` with the incident's own words and
    no signal: it can never be matched or probed until the write-up or the code
    supplies both. That is what makes the index safe to read every hour.
    """
    out: list[Tactic] = []
    seen: set[str] = set()
    for match in _ROW.finditer(text):
        date, name, rest = match.group(1).strip(), match.group(2).strip(), match.group(3)
        if not name or name.lower() in {"name", "protocol", "project", "---"}:
            continue
        if set(name) <= {"-", ":", " "}:
            continue
        if name.lower() in seen:
            continue
        seen.add(name.lower())
        loss = ""
        for cell in rest.split("|"):
            cell = cell.strip()
            if "$" in cell or "loss" in cell.lower():
                loss = cell
                break
        line = f"{name} {date}".strip() + (f" ({loss})" if loss else "")
        out.append(make_tactic(
            name=name,
            family=family_for(line),
            mechanism=line,
            provenance=Provenance.of(source, line, url=url, retrieved_at=retrieved_at,
                                     commit=commit),
            category=category_for(line),
            signals=(),
            proposed=True,
            limitations=(
                "an incident name is a lead: it has no mechanism and no signal "
                "until the write-up or the code is read"
            ),
            ident=f"incident-{re.sub(r'[^a-z0-9]+', '-', name.lower())[:40]}",
        ))
        if len(out) >= MAX_INCIDENT_ROWS:
            break
    return out


@dataclass(frozen=True)
class ObservedPair:
    """Two modelled classes named in one document, in the order they appear.

    This is the *evidence* behind a composed tactic: not an opinion that two
    classes could chain, but a public write-up that names both. The pair is
    directed by first mention, so a document that says "a manipulated oracle let
    the attacker withdraw" yields ``oracle-manipulation -> asset-theft``.
    """

    first: str
    second: str
    document: str
    source: str = ""

    @property
    def key(self) -> str:
        return f"{self.first}|{self.second}"

    def to_dict(self) -> dict:
        return {"first": self.first, "second": self.second,
                "document": self.document, "source": self.source}


def categories_in(text: str) -> tuple[str, ...]:
    """Every modelled class the text names, ordered by first mention.

    The scan is the same vocabulary ``category_for`` uses, so a class is only
    seen here when it is seen there -- there is one notion of "this document
    names class X", not two.
    """
    positions: dict[str, int] = {}
    for hint, category in CATEGORY_HINTS:
        position = _hint_span(text, hint)
        if position < 0:
            continue
        if category not in positions or position < positions[category]:
            positions[category] = position
    return tuple(sorted(positions, key=lambda c: positions[c]))


def observe(text: str, *, document: str, source: str = "") -> tuple[ObservedPair, ...]:
    """The directed class pairs one document names, adjacent and non-adjacent.

    Every ordered pair of distinct classes is emitted, not only neighbours: a
    write-up that mentions a manipulated price and a withdrawal states the chain
    whatever else it says between them. The support a corpus counts is the number
    of *distinct documents*, so one anecdote cannot make a chain.
    """
    found = categories_in(text)
    pairs: list[ObservedPair] = []
    for index, first in enumerate(found):
        for second in found[index + 1:]:
            if first != second:
                pairs.append(ObservedPair(first, second, document, source))
    return tuple(pairs)


def extract(text: str, *, source: str, url: str = "", retrieved_at: str = "",
            commit: str = "", kind: str = "markdown") -> list[Tactic]:
    """Dispatch on the document's shape; ``kind`` is a hint, not a promise."""
    if kind in ("registry", "swc"):
        heading = re.search(r"^#\s+(.{3,120})$", text, re.M)
        title = heading.group(1).strip() if heading else source
        entry = re.search(r"SWC-(\d+)", title) or re.search(r"SWC-(\d+)", text[:400])
        entry_id = f"SWC-{entry.group(1)}" if entry else ""
        tactic = from_registry_entry(entry_id or source, title, text, source=source,
                                     url=url, retrieved_at=retrieved_at, commit=commit)
        return [tactic] if tactic else []
    if kind in ("index", "incidents", "incident-table"):
        # A dated write-up carries a mechanism; a bare table row does not, and a
        # bullet list is navigation until proven otherwise. Try the richest
        # shape first and fall back honestly.
        for reader in (from_incident_headings, from_incident_table):
            found = reader(text, source=source, url=url, retrieved_at=retrieved_at,
                           commit=commit)
            if found:
                return found
        return from_incident_table(text, source=source, url=url,
                                   retrieved_at=retrieved_at, commit=commit)
    if kind == "catalogue":
        found = from_table_catalogue(text, source=source, url=url,
                                     retrieved_at=retrieved_at, commit=commit)
        if found:
            return found
        return from_catalogue(text, source=source, url=url, retrieved_at=retrieved_at,
                              commit=commit)
    if kind in ("audit-report", "contest"):
        return from_audit_report(text, source=source, url=url,
                                 retrieved_at=retrieved_at, commit=commit)
    if kind in ("finding", "audit"):
        return from_finding(text, source=source, url=url,
                            retrieved_at=retrieved_at, commit=commit)
    return from_markdown(text, source=source, url=url, retrieved_at=retrieved_at,
                         commit=commit)

