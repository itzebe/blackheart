"""DeFi source tells the Solidity pack did not name.

The objective catalogue models 30 attack classes, but a class a source scanner
cannot name is invisible until a hand-authored model happens to cover it. These
rules close that gap for the classes a smart-contract program pays for --
rounding direction, decimals, storage layout, governance snapshots, liquidation
health, slippage, donation-inflated accounting, signature domain and replay,
unchecked transfers, unbounded loops, `abi.encodePacked` collisions, inline
assembly, permit deadlines and an arbitrary call target.

Every rule is a distinctive source shape with an optional guard and an objective
category, and every rule has a guarded twin in
``tests/test_scan_defi.py``. A flag is a lead, never a finding.
"""

from __future__ import annotations

import re

from ..ingest.import_resolve import dependency_texts
from .model import ScanRule

_SOL = "Solidity"

_CAST = re.compile(r"^(address|bool|uint\d*|int\d*|bytes\d*|string|bytes)\s*\(")
_DYNAMIC_TYPES = ("string", "bytes")


def _split_top_level(text: str) -> list[str]:
    """Split a call's arguments on the commas outside nested parentheses."""
    parts: list[str] = []
    depth = start = 0
    for index, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(text[start:index])
            start = index + 1
    parts.append(text[start:])
    return parts


def _call_arguments(source: str, start: int) -> list[str]:
    """The arguments of the call whose ``(`` follows ``start``, balanced."""
    open_paren = source.find("(", start)
    if open_paren < 0:
        return []
    depth = 0
    for index in range(open_paren, len(source)):
        ch = source[index]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return _split_top_level(source[open_paren + 1:index])
    return []


_TYPE_NAME = r"(address|bool|uint\d*|int\d*|bytes\d*|string|bytes)"
_TYPE_MODIFIERS = (
    r"(?:\s+(?:public|private|internal|external|constant|immutable|memory|"
    r"calldata|storage|payable|indexed|virtual|override))*"
)
_FUNCTION_KEYWORD = re.compile(r"\b(?:function|constructor|modifier|receive|fallback)\b")
_CONTRACT_KEYWORD = re.compile(r"\b(?:abstract\s+)?(?:contract|library|interface)\b")


def _types_in(text: str, name: str) -> set[str]:
    """Every type ``name`` is declared with in ``text``."""
    pattern = re.compile(
        r"\b" + _TYPE_NAME + r"\b" + _TYPE_MODIFIERS + r"\s+" + re.escape(name) + r"\b"
    )
    return {m.group(1) for m in pattern.finditer(text)}


def _block_span(source: str, start: int) -> tuple[int, int] | None:
    """The brace block that begins at or after ``start``, balanced."""
    open_brace = source.find("{", start)
    if open_brace < 0:
        return None
    depth = 0
    for index in range(open_brace, len(source)):
        ch = source[index]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return start, index
    return None


def _enclosing_function(source: str, pos: int) -> tuple[int, int] | None:
    """The span of the function whose body contains ``pos``, header included."""
    headers: list[int] = []
    for match in _FUNCTION_KEYWORD.finditer(source, 0, pos):
        headers.append(match.start())
        if len(headers) > 40:
            headers.pop(0)
    for start in reversed(headers):
        span = _block_span(source, start)
        if span and span[1] >= pos:
            return span
    return None


def _outside_functions(text: str) -> str:
    """``text`` with every function block removed, so only declarations remain."""
    pieces: list[str] = []
    cursor = 0
    for match in _FUNCTION_KEYWORD.finditer(text):
        span = _block_span(text, match.start())
        if span and span[1] > cursor:
            pieces.append(text[cursor:match.start()])
            cursor = span[1] + 1
    pieces.append(text[cursor:])
    return "".join(pieces)


def _contract_scope_text(source: str, pos: int) -> str:
    """The enclosing contract's declarations, with function bodies removed."""
    for match in reversed(list(_CONTRACT_KEYWORD.finditer(source, 0, pos))):
        span = _block_span(source, match.start())
        if span and span[1] >= pos:
            return _outside_functions(source[span[0]:span[1]])
    return _outside_functions(source)


_CONTRACT_HEADER = re.compile(
    r"\b(?:abstract\s+)?(?:contract|library|interface)\s+(\w+)\s*(?:is\s+([^{]+?))?\s*\{"
)


def _bases(source: str, pos: int) -> list[str]:
    """The base contracts named in the enclosing contract's ``is`` clause."""
    last = None
    for match in _CONTRACT_HEADER.finditer(source, 0, pos):
        last = match
    if last is None:
        return []
    span = _block_span(source, last.start())
    if not (span and span[1] >= pos):
        return []
    return [b.split("(")[0].strip() for b in (last.group(2) or "").split(",") if b.strip()]


def _dependency_texts(context) -> dict[str, str]:
    """The file's import closure, read once per file."""
    if context is None or context.root is None or context.path is None:
        return {}
    cached = context.cache.get("deps")
    if cached is None:
        try:
            seed = str(context.path.relative_to(context.root))
        except ValueError:
            seed = str(context.path)
        try:
            cached = dependency_texts(context.root, seed)
        except OSError:
            cached = {}
        context.cache["deps"] = cached
    return cached


def _declaration_text(source: str, name: str, context) -> str:
    """The body of ``library|contract|interface name``: this file, else a dependency."""
    pattern = re.compile(
        r"\b(?:abstract\s+)?(?:library|contract|interface)\s+" + re.escape(name) + r"\b")
    for text in (source, *_dependency_texts(context).values()):
        match = pattern.search(text)
        if match:
            span = _block_span(text, match.start())
            if span:
                return text[span[0]:span[1]]
    return ""


def _declared_type(source: str, name: str, pos: int, context=None) -> str:
    """The type ``name`` has at ``pos``: the nearest scope, else the contract's.

    Shadowing is the reason this is scope-aware: a local ``string name`` must
    win over a state ``bytes32 name``. Two declarations with different types in
    the same scope are ambiguous and stay unknown -- an ambiguous type is not a
    safe one.
    """
    span = _enclosing_function(source, pos)
    if span:
        local = _types_in(source[span[0]:span[1]], name)
        if len(local) == 1:
            return next(iter(local))
        if len(local) > 1:
            return ""
    outer = _types_in(_contract_scope_text(source, pos), name)
    if len(outer) == 1:
        return next(iter(outer))
    if outer:
        return ""
    # A state variable a base contract declares is still this contract's.
    for base in _bases(source, pos):
        inherited = _types_in(
            _outside_functions(_declaration_text(source, base, context)), name)
        if len(inherited) == 1:
            return next(iter(inherited))
        if inherited:
            return ""
    return ""


def _return_type(source: str, function_name: str) -> str:
    """The declared return type of a same-file function, or ``""``."""
    types: set[str] = set()
    for match in re.finditer(r"\bfunction\s+" + re.escape(function_name) + r"\s*\(", source):
        header_end = source.find("{", match.start())
        header = source[match.start():header_end if header_end >= 0 else len(source)]
        returns = re.search(r"\breturns\s*\(([^)]*)\)", header)
        if not returns:
            return ""
        first = returns.group(1).split(",")[0].strip()
        declared = re.match(_TYPE_NAME + r"\b", first)
        if not declared:
            return ""
        types.add(declared.group(1))
    return next(iter(types)) if len(types) == 1 else ""


def _argument_kind(source: str, argument: str, pos: int, context=None) -> str:
    """``fixed``, ``dynamic`` or ``unknown`` for one packed argument."""
    arg = argument.strip()
    if not arg:
        return "unknown"
    if re.fullmatch(r"\d+|0x[0-9a-fA-F]+", arg):
        return "fixed"
    if re.fullmatch(r"hex(?:\"[0-9a-fA-F]*\"|'[0-9a-fA-F]*')", arg):
        return "fixed"          # a bytesN literal has a declared width
    if arg[0] in "\"'":
        return "dynamic"
    cast = _CAST.match(arg)
    if cast:
        return "dynamic" if cast.group(1) in _DYNAMIC_TYPES else "fixed"
    # Hash builtins return a fixed-width digest (32 bytes; ripemd160 is 20).
    if re.match(r"(?:keccak256|sha256|ripemd160)\s*\(", arg):
        return "fixed"
    if re.fullmatch(r"(?:msg\.sender|tx\.origin|address\(this\)|block\.\w+)", arg):
        return "fixed"
    if re.fullmatch(r"[A-Za-z_]\w*", arg):
        declared = _declared_type(source, arg, pos, context)
        if declared:
            return "dynamic" if declared in _DYNAMIC_TYPES else "fixed"
        return "unknown"
    # A call is typed by its callee's declared return: a function in this file,
    # or a library member whose library lives in a dependency.
    call = re.match(r"(?:this\.)?([A-Za-z_]\w*)\s*\(", arg)
    if call:
        declared = _return_type(source, call.group(1))
        if declared:
            return "dynamic" if declared in _DYNAMIC_TYPES else "fixed"
        return "unknown"
    member = re.match(r"([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(", arg)
    if member:
        declared = _return_type(
            _declaration_text(source, member.group(1), context), member.group(2))
        if declared:
            return "dynamic" if declared in _DYNAMIC_TYPES else "fixed"
    return "unknown"


def _packed_values_can_collide(source: str, match, context=None) -> bool:
    """``encodePacked`` collides only when a dynamic value is packed.

    Two fixed-width fields (address, uintN, bytesN, bool) cannot be re-split,
    so Uniswap's ``encodePacked(token0, fee, token1)`` is not this rule's shape,
    and neither is ``encodePacked(owner, uint96(amount))``. The types come from
    the file's own declarations, because a bare identifier says nothing about
    its width; an argument whose type is not declared stays a lead -- an
    unknown type is not a safe one.
    """
    arguments = _call_arguments(source, match.start())
    if not arguments:
        return True
    if len(arguments) < 2:
        return False
    return any(_argument_kind(source, a, match.start(), context) != "fixed"
               for a in arguments)


def _r(
    name: str,
    category: str,
    severity: str,
    pattern: str,
    guard: str = "",
    guard_lines: int = 0,
    rationale: str = "",
    question: str = "",
    match_filter=None,
) -> ScanRule:
    return ScanRule(
        name=name,
        category=category,
        severity=severity,
        languages=(_SOL,),
        pattern=pattern,
        guard=guard,
        guard_lines=guard_lines,
        rationale=rationale,
        question=question,
        match_filter=match_filter,
    )


SOLIDITY_RULES: tuple[ScanRule, ...] = (
    _r("sol-narrowing-cast-limit", "accounting-manipulation", "high",
       r"\b(?:u?int(?:8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144"
       r"|152|160|168|176|184|192|200|208|216|224|232|240|248))\s*\(\s*\w+\s*\)"
       r"\s*(?:<=|<|>=|>)",
       guard=r"type\s*\(\s*u?int\d*\s*\)\s*\.max|SafeCast|toUint\d+\(",
       guard_lines=1,
       rationale="A narrowing cast inside a comparison reads a truncated value, "
                 "so the limit is checked against a different number than the one "
                 "the code then pays or stores.",
       question="Can I pass a value whose low bits pass the limit while the full "
                "value is what moves?"),
    _r("sol-default-visibility", "access-control", "medium",
       r"function\s+(?![^{;]*\b(?:public|external|internal|private)\b)"
       r"[A-Za-z_]\w*\s*\([^)]*\)[^{;]*\{",
       rationale="A 0.4 function with no visibility keyword is public: a helper "
                 "meant to be internal is callable by anyone.",
       question="Which unmarked function can I call directly?",
       ),
    _r("sol-div-before-mul", "rounding-precision", "medium",
       r"\b\w+\s*/\s*\w+\s*\*\s*\w+",
       guard=r"mulDiv|Math\.mulDiv|fullMulDiv",
       rationale="Dividing before multiplying truncates the intermediate value, "
                 "so the result is systematically smaller than the exact one.",
       question="Does the truncated intermediate let me round in my favour?"),
    _r("sol-hardcoded-decimals", "decimals-mismatch", "medium",
       r"\b\w*[Aa]mount\w*\s*\*\s*1e18\b",
       guard=r"decimals\s*\(|10\s*\*\*\s*",
       rationale="Scaling a token amount by 1e18 assumes 18 decimals; a 6- or "
                 "8-decimal token is then mispriced by 10^12 or 10^10.",
       question="Can I pick the token whose decimals break this scale?"),
    _r("sol-sstore-literal-slot", "storage-collision", "high",
       r"\bsstore\s*\(\s*(?:0x[0-9a-fA-F]+|\d+)\s*,",
       guard=r"sstore\s*\(\s*\w+\.slot",
       rationale="Writing a literal storage slot in assembly can collide with a "
                 "declared variable or another library's layout.",
       question="Does this slot collide with state another contract also uses?"),
    _r("sol-governance-live-balance", "governance-manipulation", "high",
       r"function\s+castVote\w*\s*\([\s\S]{0,500}?\bbalanceOf\s*\(",
       guard=r"getPastVotes|getPriorVotes|snapshot|checkpoints",
       guard_lines=12,
       rationale="Reading the live balance when a vote is cast lets a flash loan "
                 "buy the vote and repay it in the same transaction.",
       question="Can I borrow the voting power, vote, and repay in one transaction?"),
    _r("sol-liquidation-no-health-check", "liquidation-bypass", "high",
       r"function\s+liquidate\w*\s*\([\s\S]{0,400}?\b(?:safeTransfer|transfer|call)\b",
       guard=r"isLiquidatable|healthFactor|_isHealthy|liquidatable",
       guard_lines=12,
       rationale="A liquidation that moves collateral without checking the "
                 "position's health lets a healthy position be seized.",
       question="Can I liquidate a position that is not actually unsafe?"),
    _r("sol-slippage-zero-min", "slippage-manipulation", "high",
       r"(?:amountOutMin|minAmountOut|minOut)\s*[:=]\s*0\b|"
       r"\bswap\w*\s*\([^;\n]*,\s*0\s*,",
       guard=r"(?:amountOutMin|minAmountOut|minOut)\s*[:=]\s*[1-9]|minOut\b",
       rationale="A swap with a zero minimum output accepts any price, so a "
                 "sandwich extracts the whole difference.",
       question="Can I move the price and have this swap accept the result?"),
    _r("sol-totalassets-donation", "accounting-manipulation", "high",
       r"totalAssets\s*\(\s*\)[^{;]*\{[\s\S]{0,200}?balanceOf\s*\(\s*address\s*\(\s*this\s*\)",
       guard=r"_totalAssets|storedTotal|accounted|internal",
       guard_lines=3,
       rationale="A vault total read from the token balance is inflated by a "
                 "direct donation, which rounds the next deposit to zero shares.",
       question="Can I donate to move the share price without minting shares?"),
    _r("sol-ecrecover-no-domain", "signature-bypass", "high",
       r"\becrecover\s*\(",
       guard=r"DOMAIN_SEPARATOR|domainSeparator|chainId|block\.chainid|address\s*\(\s*this\s*\)",
       rationale="A signature digest with no chain id or contract address can be "
                 "replayed on another chain or another deployment.",
       question="Can I replay this signature on another chain or contract?"),
    _r("sol-ecrecover-zero-address", "signature-bypass", "high",
       r"\becrecover\s*\([^;]*\)\s*;",
       guard=r"address\s*\(\s*0\s*\)",
       guard_lines=1,
       rationale="ecrecover returns address(0) for a malformed signature, so a "
                 "missing zero check can accept an invalid signature.",
       question="Can I pass a malformed signature that recovers to address(0)?"),
    _r("sol-unchecked-transfer", "silent-transfer-failure", "high",
       r"\b\w+\.transfer\s*\([^;]*\)\s*;",
       guard=r"require\s*\(\s*\w+\.transfer|safeTransfer|"
             r"bool\s+\w+\s*=\s*\w+\.transfer|return\s+\w+\.transfer|"
             r"super\.transfer|payable|address\s*\(",
       rationale="An ERC20 transfer returns false instead of reverting; ignoring "
                 "the return value credits a transfer that did not happen.",
       question="Can I make the transfer fail and still be credited?"),
    _r("sol-unbounded-loop", "denial-of-service", "medium",
       r"for\s*\(\s*(?:uint\d*|int\d*)?\s*\w+\s*=\s*0\s*;\s*\w+\s*<\s*\w+\.length\s*;",
       guard=r"MAX_|maxIterations|maxBatch|\bbreak\b",
       rationale="A loop over a caller-growable array can exceed the block gas "
                 "limit, so a later caller can never complete the function.",
       question="Can I grow this array until the function always reverts?"),
    _r("sol-encodepacked-collision", "replay-forgery", "high",
       r"abi\.encodePacked\s*\(",
       guard=r"abi\.encode\s*\(",
       # The type decides: fixed-width fields cannot be re-split, so the filter
       # reads the file's own declarations instead of guessing from the text.
       match_filter=_packed_values_can_collide,
       rationale="Two dynamic values packed without a separator can be re-split "
                 "differently, so two different inputs hash to the same digest.",
       question="Can I find two inputs that pack to the same bytes?"),
    _r("sol-inline-assembly", "state-inconsistency", "low",
       r"\bassembly\b[^{;]*\{",
       guard=r"memory-safe",
       rationale="Inline assembly bypasses the compiler's checks; a storage or "
                 "call effect there is invisible to a source-level model.",
       question="What does this assembly write or call that the model cannot see?"),
    _r("sol-permit-no-deadline", "replay-forgery", "high",
       r"function\s+permit\s*\([^)]*\)",
       guard=r"deadline",
       rationale="A permit with no deadline stays valid forever, so a leaked "
                 "signature can be submitted at any time.",
       question="Can I hold this signature and submit it later?"),
    _r("sol-arbitrary-call-target", "cross-protocol-trust", "high",
       r"\b(?:target|to|dest|recipient)\.call\s*[({]",
       guard=r"allowlist|whitelist|trusted|require\s*\([^)]*==",
       guard_lines=2,
       rationale="Calling an address the caller chooses makes the contract a "
                 "confused deputy for any protocol it can reach.",
       question="Can I point this call at a contract of my choosing?"),
    _r("sol-fill-status-unguarded", "cross-chain-replay", "high",
       r"\b[A-Za-z_]\w*(?:[Ss]tatus(?:es)?|[Ff]ills?|[Nn]onces?|[Ee]xecuted"
       # ``=(?!=)`` matters: a bare ``=`` also matched the first ``=`` of ``==``,
       # so reading a fill status (``if (fillStatuses[h] == Filled) revert``) was
       # reported as writing it.
       r"|[Pp]rocessed|[Cc]onsumed)\s*\[[^\]\n]{1,80}\]\s*(?:=(?!=)|\|=(?!=))",
       guard=r"(?:if|require)\s*\(\s*!?\s*[\w$.]*(?:[Nn]onces?|[Ss]tatus(?:es)?"
             r"|[Ff]ills?|[Ee]xecuted|[Pp]rocessed|[Cc]onsumed)\s*\["
             r"|[Ss]tatus(?:es)?\s*\[[^\]\n]*\]\s*(?:==|!=)"
             r"|[Nn]onces?\s*\[[^\]\n]*\]\s*(?:==|!=)"
             r"|(?:validate|verify|check)\w*(?:Quote|Nonce|Signature|Order|Message|Fill|Relay)\w*\s*\(",
       guard_lines=8,
       rationale="A fill/claim status map is written with no read of it in the same "
                 "window, so the same relay, order or nonce can be processed twice "
                 "and paid twice.",
       question="Can I replay this id and have it settled a second time?"),
    _r("sol-memory-offset-lower-bound-only", "state-inconsistency", "high",
       r"\b\w*(?:[Oo]ffset|[Pp]tr)\w*\s*>=?\s*(?:0x23|0x24|35|36)\b",
       guard=r"(?:[Oo]ffset|[Pp]tr)\w*\s*<=?\s*|MAX_\w*[Oo]ffset|withinBound"
             r"|_checkOffset|type\s*\(\s*uint256\s*\)\s*\.max",
       guard_lines=2,
       rationale="A memory offset is checked only against a lower bound, so a huge "
                 "offset makes base+offset wrap onto the free memory pointer and the "
                 "next allocation overwrites a call that was already validated.",
       question="Can I choose an offset that wraps and rewrites memory the contract "
                "already trusted?"),
    _r("sol-free-memory-pointer-write", "state-inconsistency", "high",
       r"mstore\s*\(\s*0x40\s*,",
       guard=r"mstore\s*\(\s*0x40\s*,\s*add\s*\(\s*mload\s*\(\s*0x40\s*\)"
             r"|freeMemoryPointer|_setFreeMem",
       rationale="Solidity keeps its free memory pointer at 0x40; writing it from "
                 "anything other than the mload(0x40)+n allocator idiom relocates "
                 "every later allocation to an address the writer chose.",
       question="Can I make the next allocation land on memory the contract already "
                "validated?"),
    _r("sol-multicall-msgvalue", "state-inconsistency", "high",
       # A non-payable function cannot receive value at all (Solidity reverts on
       # msg.value != 0), so the class is impossible there: Across's MultiCaller
       # is exactly that shape and was reported as a lead.
       r"function\s+multicall\w*\s*\([^;{]*\bpayable\b",
       guard=r"msg\.value\s*-|value\s*-=|\bvalueUsed\b|\bremainingValue\b",
       guard_lines=10,
       rationale="A multicall that delegatecalls each entry in the caller's context "
                 "lets every sub-call see the full msg.value, so one payment is "
                 "credited once per entry.",
       question="Can I pay once and have several entries each count my full "
                "msg.value?"),
    _r("sol-permit-griefing", "denial-of-service", "medium",
       r"function\s+\w*[Pp]ermit\w*(?:And|Then|With|For)\w*\s*\(",
       guard=r"\btry\s|\bcatch\s*\(",
       guard_lines=12,
       rationale="A single permit-and-act transaction reverts when a front-runner "
                 "submits the public permit first, so the victim's action never "
                 "happens.",
       question="Can I consume the permit nonce and make the victim's transaction "
                "fail?"),
    _r("sol-gasleft-unchecked", "denial-of-service", "medium",
       r"\bgasleft\s*\(\s*\)",
       guard=r"gasleft\s*\(\s*\)\s*[<>]=?\s*[1-9]|\bgasReserve\b|\bminGas\b",
       guard_lines=3,
       rationale="A call that forwards every unit of gas to an untrusted callee "
                 "leaves the caller 1/64 (EIP-150), so its own cleanup may not run.",
       question="Can I burn the caller's gas so its post-call bookkeeping never "
                "executes?"),
    _r("sol-rate-limit-per-tx", "cross-chain-replay", "high",
       r"\bamount\s*<=?\s*\w*(?:Max|Limit|Cap|PerTx|MAX)\w*",
       guard=r"\bwindow\w*|\bWindow\w*|\btotal\w*\s*\+|\bcumulative\b"
             r"|\bsince\b|\bperiod\b",
       guard_lines=8,
       rationale="A per-transaction cap with no cumulative window cap lets one "
                 "large transfer be split into several that each pass.",
       question="Can I split one transfer across transactions to stay under the "
                "per-transaction limit?"),
    _r("sol-self-balance-credit", "accounting-manipulation", "high",
       r"(?:balances|deposits|credits|shares|owed)\s*\[[^\]]{0,80}\]\s*\+=\s*[^;]{0,120}?"
       r"address\s*\(\s*this\s*\)\s*\.balance",
       guard=r"transferFrom\s*\(\s*msg\.sender|msg\.value",
       guard_lines=3,
       rationale="A credited balance raised from the contract's own balance counts "
                 "value the protocol emitted as a fresh deposit, so each payout "
                 "manufactures the deposit that justifies the next one and the "
                 "protocol pays the attacker with its own float.",
       question="Can I make the protocol send value to itself and have this path "
                "count it as a new deposit?"),
    _r("sol-receive-credits-unfunded", "accounting-manipulation", "high",
       r"receive\s*\(\s*\)\s*(?:external\s+)?payable\s*\{[\s\S]{0,240}?"
       r"(?:balances|deposits|credits|shares)\s*\[[^\]]{0,80}\]\s*\+=",
       guard=r"msg\.value",
       guard_lines=2,
       rationale="A payable fallback that credits a ledger from whatever arrives, "
                 "instead of from the value this call carried, counts the "
                 "protocol's own refund or rebate as somebody's deposit.",
       question="Can I route the protocol's own payout back in so it is credited "
                "as a deposit?"),
)
