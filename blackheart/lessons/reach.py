"""Decide whether a conjecture's sink is reachable, or why it is not.

``lessons plan`` says a sink exists. This joins that lead to the dataflow pass
and answers the next question: can an unprivileged caller move a value they
control into it, or does an authorisation gate stand in the way?

Four statuses, and nothing softer:

* ``REACHABLE`` -- a tainted caller-controlled value reaches the sink on a path
  with no gate. Still a lead, not a finding.
* ``GATED`` -- the value reaches the sink but a gate guards the path, and the
  gate is named.
* ``UNREACHABLE`` -- the sink is there and the analysis found no tainted path to
  it. At the analysis's precision this is evidence, not proof.
* ``UNSUPPORTED`` -- no analysis exists for this chain or this file, so nothing
  can be said. Counted, never folded into "clean".

EVM (Solidity) uses the SSA/taint pass in :mod:`blackheart.dataflow`. Every other
chain uses a **source-level approximation** -- function boundary, entry-point
visibility, and the chain's own gate tokens -- and every such row is labelled
``approximate``. The approximation follows no values through assignments; it can
only say "a sink sits in an externally callable function with no gate before it",
which is exactly the chain-primitive shape the matrix already names.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from ..chains.matrix import chains_for
from .digest import SINKS
from .plan import Conjecture, Plan

REACHABLE = "REACHABLE"
GATED = "GATED"
UNREACHABLE = "UNREACHABLE"
UNSUPPORTED = "UNSUPPORTED"
STATUSES = (REACHABLE, GATED, UNREACHABLE, UNSUPPORTED)

#: How far from a conjecture's line a flow may sit. A sink can span two lines.
_LINE_WINDOW = 2


@dataclass(frozen=True)
class Reach:
    conjecture: str
    path: str
    line: int
    chain: str
    category: str
    status: str
    precision: str
    detail: str = ""
    gate: str = ""
    sink: str = ""

    def to_dict(self) -> dict:
        return {"conjecture": self.conjecture, "path": self.path, "line": self.line,
                "chain": self.chain, "category": self.category,
                "status": self.status, "precision": self.precision,
                "detail": self.detail, "gate": self.gate, "sink": self.sink}


@dataclass
class ReachReport:
    root: str
    rows: list[Reach] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        return {status: sum(1 for row in self.rows if row.status == status)
                for status in STATUSES}

    def to_dict(self) -> dict:
        return {"root": self.root, "rows": [row.to_dict() for row in self.rows],
                "counts": self.counts(), "notes": list(self.notes),
                "doctrine": ("a REACHABLE row is a lead: taint reached the sink, "
                             "which still has to be made to move value. GATED and "
                             "UNREACHABLE are evidence at the stated precision, "
                             "not proof. UNSUPPORTED is not clean.")}


# --------------------------------------------------------------------------- #
# EVM: the SSA pass
# --------------------------------------------------------------------------- #

def _ssa_rows(conjectures: list[Conjecture], text: str, path: str,
              chain: str) -> list[Reach]:
    from ..dataflow.ssa import analyse_source

    try:
        analysis = analyse_source({Path(path).name: text})
    except Exception as exc:  # an unparsable file is unsupported, never clean
        return [Reach(c.id, c.path, c.line, chain, c.category, UNSUPPORTED,
                      "none", f"{type(exc).__name__}: {exc}")
                for c in conjectures]
    flows = list(getattr(analysis, "flows", ()))
    parsed = bool(getattr(analysis, "contracts", ()))
    rows: list[Reach] = []
    for conjecture in conjectures:
        near = sorted((f for f in flows if abs(f.line - conjecture.line) <= _LINE_WINDOW),
                      key=lambda f: (abs(f.line - conjecture.line), not f.unprivileged))
        if near:
            flow = near[0]
            status = REACHABLE if flow.unprivileged else GATED
            rows.append(Reach(
                conjecture.id, conjecture.path, conjecture.line, chain,
                conjecture.category, status, "ssa",
                detail=f"{flow.sink}: {flow.source}",
                gate="" if status == REACHABLE else (flow.guard or "not externally callable"),
                sink=flow.sink))
        elif parsed:
            rows.append(Reach(conjecture.id, conjecture.path, conjecture.line, chain,
                              conjecture.category, UNREACHABLE, "ssa",
                              detail="no tainted path to this line"))
        else:
            rows.append(Reach(conjecture.id, conjecture.path, conjecture.line, chain,
                              conjecture.category, UNSUPPORTED, "none",
                              detail="the Solidity front end parsed no contract"))
    return rows


# --------------------------------------------------------------------------- #
# Non-EVM: source-level approximation, honestly labelled
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class _Shape:
    signature: re.Pattern
    entry: re.Pattern
    gate: re.Pattern


_SOLANA = _Shape(
    signature=re.compile(r"\b(?:pub\s+)?fn\s+[A-Za-z_]\w*\s*[(<]"),
    entry=re.compile(r"\bpub\s+fn\s+[A-Za-z_]\w*"),
    gate=re.compile(r"is_signer|has_one|require!|require_keys_eq|Signer<'|"
                    r"constraint\s*=|assert_keys_eq|assert_eq!\s*\(.*owner"),
)
_STELLAR = _Shape(
    signature=re.compile(r"\bfn\s+[A-Za-z_]\w*\s*[(<]"),
    entry=re.compile(r"\bpub\s+fn\s+[A-Za-z_]\w*"),
    gate=re.compile(r"require_auth|require_auth_for_args|check_auth"),
)
_MOVE = _Shape(
    signature=re.compile(r"\bfun\s+[A-Za-z_]\w*\s*[(<]"),
    entry=re.compile(r"\bpublic\s+(?:entry\s+)?fun\s+[A-Za-z_]\w*"),
    gate=re.compile(r"\bsigner\b|assert!|abort\s|only_owner|has_capability|"
                    r"is_owner|assert_no_pending"),
)
_TON = _Shape(
    signature=re.compile(r"\b(?:recv_internal|recv_external)\b|\bfun\s+\w+\s*\("),
    entry=re.compile(r"\b(?:recv_internal|recv_external)\b"),
    gate=re.compile(r"throw_unless|throw_if|authenticate|check_sender|"
                    r"load_data\(\)\.sender|sender_address"),
)
_SHAPES = {"solana": _SOLANA, "stellar": _STELLAR, "aptos": _MOVE,
           "sui": _MOVE, "ton": _TON}

#: Caller-controlled names per chain, used to decide whether a sink's own line
#: carries input. This is line-local: it is not value tracking, and it is why
#: every non-EVM row is labelled approximate.
_CALLER_SOURCES = {
    "solana": re.compile(r"\baccounts?\b|\bctx\b|instruction_data|"
                         r"\bmsg\b|\bpayer\b|\bauthority\b"),
    "stellar": re.compile(r"\benv\b|\baddress\b|\bfrom\b|\bto\b"),
    "aptos": re.compile(r"\bsigner\b|\bctx\b|\baccount\b|\bfrom\b|\bto\b"),
    "sui": re.compile(r"\bctx\b|\bsender\b|\bcoin\b|\bbalance\b"),
    "ton": re.compile(r"\bload_data\b|\bsender_address\b|\bmsg\b|\bb\b"),
}



def _param_names(header: str) -> set[str]:
    """Parameter identifiers from a signature, without a language parser."""
    inner = header[header.find("(") + 1:header.rfind(")")] if "(" in header else ""
    names: set[str] = set()
    for part in inner.split(","):
        part = part.strip()
        if not part:
            continue
        token = part.split(":")[0].strip() if ":" in part else part.split()[-1]
        token = token.lstrip("&*mut ").strip()
        if token.isidentifier():
            names.add(token)
    return names


def _sink_carries_input(line: str, header: str, chain: str) -> bool:
    """True when the sink line mentions a caller-controlled source."""
    sources = _CALLER_SOURCES.get(chain)
    if sources is not None and sources.search(line):
        return True
    if any(re.search(rf"\b{re.escape(name)}\b", line) for name in _param_names(header)):
        return True
    return False


def _functions(lines: list[str], signature: re.Pattern) -> list[tuple[int, int, str]]:
    """``(first line, last line, header)`` for every brace block that is a function."""
    out: list[tuple[int, int, str]] = []
    index = 0
    while index < len(lines):
        if not signature.search(lines[index]):
            index += 1
            continue
        depth = 0
        opened = False
        end = index
        while end < len(lines) and end - index < 600:
            depth += lines[end].count("{") - lines[end].count("}")
            opened = opened or "{" in lines[end]
            if opened and depth <= 0:
                break
            end += 1
        out.append((index, min(end, len(lines) - 1), lines[index].strip()))
        index = end + 1
    return out


def _sink_hits(text: str, chain: str) -> int:
    """How many of a chain's sink shapes the file actually contains."""
    return sum(1 for pattern, _label in SINKS.get(chain, ()) if re.search(pattern, text))


def _best_chain(text: str, chains: list[str]) -> str | None:
    """The chain whose sinks the file actually uses, not merely its extension.

    A ``.rs`` file is both Solana and Stellar by extension. Picking by sink shape
    keeps a Soroban file from being read with the Anchor gate tokens.
    """
    scored = [(chain, _sink_hits(text, chain)) for chain in chains if chain in _SHAPES]
    if not scored:
        return None
    best = max(score for _chain, score in scored)
    return next(chain for chain, score in scored if score == best)


def _approx_rows(conjectures: list[Conjecture], text: str, chain: str) -> list[Reach]:
    shape = _SHAPES[chain]
    lines = text.splitlines()
    sinks = [(re.compile(pattern), label) for pattern, label in SINKS.get(chain, ())]
    functions = _functions(lines, shape.signature)
    rows: list[Reach] = []
    for conjecture in conjectures:
        target = conjecture.line - 1
        sink_label = ""
        for pattern, label in sinks:
            if 0 <= target < len(lines) and pattern.search(lines[target]):
                sink_label = label
                break
        owner = next(((start, end) for start, end, _ in functions
                      if start <= target <= end), None)
        if owner is None:
            gate = next((line.strip() for line in lines[:target + 1]
                         if shape.gate.search(line)), "")
            rows.append(Reach(conjecture.id, conjecture.path, conjecture.line, chain,
                              conjecture.category, GATED if gate else REACHABLE,
                              "approximate",
                              detail="top-level code, no function boundary",
                              gate=gate, sink=sink_label))
            continue
        start, _end = owner
        header = lines[start]
        entry = bool(shape.entry.search(header))
        gate = next((line.strip() for line in lines[start:target]
                     if shape.gate.search(line)), "")
        carries = _sink_carries_input(lines[target], header, chain)
        if not entry:
            status, detail = UNREACHABLE, "the sink is not in an externally callable function"
        elif gate:
            status, detail = GATED, f"function: {header[:90]}"
        elif not carries:
            status, detail = UNREACHABLE, "the sink line carries no caller-controlled input"
        else:
            status, detail = REACHABLE, f"function: {header[:90]}"
        rows.append(Reach(conjecture.id, conjecture.path, conjecture.line, chain,
                          conjecture.category, status, "approximate",
                          detail=detail, gate=gate, sink=sink_label))
    return rows


# --------------------------------------------------------------------------- #
# The join
# --------------------------------------------------------------------------- #

def reach(plan: Plan, *, statuses: tuple[str, ...] = STATUSES) -> ReachReport:
    """Classify every conjecture by whether its sink is reachable."""
    report = ReachReport(root=plan.root)
    by_path: dict[str, list[Conjecture]] = {}
    for conjecture in plan.conjectures:
        by_path.setdefault(conjecture.path, []).append(conjecture)

    for path, conjectures in sorted(by_path.items()):
        file = Path(path)
        try:
            text = file.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            report.rows.extend(
                Reach(c.id, c.path, c.line, c.chain, c.category, UNSUPPORTED, "none",
                      f"{type(exc).__name__}: {exc}") for c in conjectures)
            continue
        chains = list(chains_for(file, text))
        if not chains:
            report.rows.extend(
                Reach(c.id, c.path, c.line, c.chain, c.category, UNSUPPORTED, "none",
                      "no chain is attributed to this file") for c in conjectures)
            continue
        if file.suffix.lower() == ".sol":
            report.rows.extend(_ssa_rows(conjectures, text, path, "evm"))
            continue
        chain = _best_chain(text, chains)
        if chain is None:
            report.rows.extend(
                Reach(c.id, c.path, c.line, c.chain, c.category, UNSUPPORTED, "none",
                      f"no analysis for {file.suffix or 'this file type'}")
                for c in conjectures)
            continue
        report.rows.extend(_approx_rows(conjectures, text, chain))

    if any(row.precision == "approximate" for row in report.rows):
        report.notes.append(
            "approximate rows are source-level: function boundary, entry-point "
            "visibility and the chain's gate tokens, with no value tracking. A "
            "REACHABLE approximate row means the shape is unguarded, not that the "
            "value flows.")
    if any(row.status == UNSUPPORTED for row in report.rows):
        report.notes.append(
            "UNSUPPORTED is not clean: no analysis ran, so nothing is known about "
            "those sinks.")
    report.rows = [row for row in report.rows if row.status in statuses]
    report.rows.sort(key=lambda row: (row.status != REACHABLE, row.path, row.line))
    return report


def render(report: ReachReport) -> str:
    counts = ", ".join(f"{status} {count}" for status, count in report.counts().items())
    lines = [f"reachability: {report.root}", f"conjectures: {len(report.rows)} ({counts})"]
    for row in report.rows:
        where = f"{row.path}:{row.line}"
        extra = f"  gate: {row.gate}" if row.gate else (f"  {row.detail}" if row.detail else "")
        lines.append(f"  [{row.status:11}] {row.chain or '?':8} {row.precision:11} "
                     f"{row.category:24} {where}{extra}")
    lines.extend(f"note: {note}" for note in report.notes)
    return "\n".join(lines)
