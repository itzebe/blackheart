"""Reachability triage for Go deserialization leads.

A ``make([]T, n)`` (or a length-dispatched parser) is only a *remotely*
exploitable DoS when the attacker controls the length **and** the code is
reachable from a server entry point (RPC / P2P / HTTP handler). The identical
shape in a client SDK, or reading a node-written database blob, is not remote:
on the real Abelian node the three ``go-unbounded-varint-make`` leads split into
exactly these classes -- ``wire/msgblock.go`` (RPC-reachable) vs
``sdkapi/*`` (client library) vs ``blockchain/ctautchainio.go`` (local DB).

This module assigns one of:

* ``REMOTE``      -- reachable, by a reverse call path, from a server entry point;
* ``CLIENT_SDK``  -- lives in an SDK / client / wallet package the server never runs;
* ``DB_INTERNAL`` -- reads a local DB blob (the length is node-written state);
* ``BOUNDED``     -- the length is bounded in this function (an honest decoder);
* ``NO_ENTRY``    -- not shown reachable from any entry point (library / dead code).

Precedence: ``BOUNDED`` > ``CLIENT_SDK`` > ``DB_INTERNAL`` > ``REMOTE`` > ``NO_ENTRY``.
The label is triage metadata -- a lead is never a finding.
"""

from __future__ import annotations

import re
from collections import defaultdict

from .golang import GoFunction, GoSurfaceReport

REMOTE = "REMOTE"
CLIENT_SDK = "CLIENT_SDK"
DB_INTERNAL = "DB_INTERNAL"
BOUNDED = "BOUNDED"
NO_ENTRY = "NO_ENTRY"

# Directories whose whole purpose is a client library the server does not run.
_SDK_TOKENS = (
    "sdkapi/", "/sdk/", "sdk/", "walletdb", "wallet/", "rpcclient",
    "spvwallet", "mobileapi", "lightwallet", "clientsdk", "/client/",
)
# Directories that read node-written state (the count is not attacker-supplied).
_DB_TOKENS = ("chainio", "database", "blockdb", "leveldb", "bbolt", "/db/", "db.go", "chainstate")
_DB_CALL = re.compile(
    r"\b(?:db|ldb|bucket|store|blockStore|blockIndex|dbTx|database)\s*\.\s*"
    r"(?:Get|Put|Fetch|Read|View|Update|Delete)\b"
    r"|\bdbFetch\b|\bdbPut\b|\bdbGet\b|\bFetch(?:Block|Txo|Ring)\w*\b"
)

_ENTRY_PREFIX = re.compile(r"^(handle|serve|onmessage|processmessage|processquery)", re.I)
_ENTRY_SUFFIX = re.compile(r"(handler|servehttp|handlemessage|processmessage|handlesubmit)$", re.I)
_ENTRY_RECV = ("rpcserver", "server", "peer", "connmanager", "srv")

_MAKE = re.compile(r"make\s*\(\s*\[\][^,]*,\s*([A-Za-z_]\w*)")


def _key(func: GoFunction) -> tuple:
    return (func.path, func.line, func.name, func.receiver)


def _is_entry(func: GoFunction) -> bool:
    """A server-side entry point an ordinary caller can reach."""
    if func.stub:
        return False
    if func.is_handler or func.is_consensus or func.is_http_handler:
        return True
    if func.name == "main":
        return True
    name = func.name.lower()
    if _ENTRY_PREFIX.match(name) or _ENTRY_SUFFIX.search(name):
        return True
    recv = func.receiver.lower().lstrip("*")
    if any(tok in recv for tok in _ENTRY_RECV) and re.search(r"handle|serve|process|onmessage", name):
        return True
    return False


def _has_bound(func: GoFunction) -> bool:
    m = _MAKE.search(func.body)
    if not m:
        return False
    var = re.escape(m.group(1))
    return re.search(rf"if\s+{var}\s*>\s*[^;{{\n]{{1,48}}\{{", func.body) is not None


def _is_sdk(path: str) -> bool:
    low = path.replace("\\", "/").lower()
    return any(tok in low for tok in _SDK_TOKENS)


def _is_db(func: GoFunction) -> bool:
    low = func.path.replace("\\", "/").lower()
    return any(tok in low for tok in _DB_TOKENS) or _DB_CALL.search(func.body) is not None


class GoReachIndex:
    """Reverse call index (callee -> callers) over a recovered Go surface."""

    def __init__(self, report: GoSurfaceReport) -> None:
        self._by_key: dict[tuple, GoFunction] = {}
        self._name_to_keys: dict[str, set[tuple]] = defaultdict(set)
        for func in report.functions:
            key = _key(func)
            self._by_key[key] = func
            self._name_to_keys[func.name].add(key)
        self._callers: dict[tuple, set[tuple]] = defaultdict(set)
        for func in report.functions:
            caller = _key(func)
            for call in func.calls:
                callee_name = call.rsplit(".", 1)[-1]
                for callee_key in self._name_to_keys.get(callee_name, ()):
                    if callee_key != caller:
                        self._callers[callee_key].add(caller)

    def reachable_from_entry(self, func: GoFunction, *, max_depth: int = 10) -> bool:
        if _is_entry(func):
            return True
        seen = {_key(func)}
        frontier = [_key(func)]
        for _ in range(max_depth):
            next_frontier: list[tuple] = []
            for key in frontier:
                for caller_key in self._callers.get(key, ()):
                    if caller_key in seen:
                        continue
                    seen.add(caller_key)
                    caller = self._by_key.get(caller_key)
                    if caller is not None and _is_entry(caller):
                        return True
                    next_frontier.append(caller_key)
            if not next_frontier:
                break
            frontier = next_frontier
        return False

    def classify(self, func: GoFunction) -> str:
        if _has_bound(func):
            return BOUNDED
        if _is_sdk(func.path):
            return CLIENT_SDK
        if _is_db(func):
            return DB_INTERNAL
        return REMOTE if self.reachable_from_entry(func) else NO_ENTRY


# Sort weight: a remote lead outranks an otherwise-equal local one; an honest
# (bounded) decoder and an unreachable library function rank lowest.
REACHABILITY_RANK = {REMOTE: 0, "": 1, NO_ENTRY: 2, DB_INTERNAL: 3, CLIENT_SDK: 4, BOUNDED: 5}
