"""Language rule packs for the universal scanner.

Each rule is a high-signal regex for a shape that is *usually* a weakness, plus
an optional ``guard`` that suppresses the lead when the safe form is present on
the same line (or a few lines above). That guard is what keeps the guarded twin
clean, so the pack is a detector rather than a grep for a keyword.

Every rule maps to a category in ``objectives._OBJECTIVE_CATALOG``; the mapping
is validated at import by :class:`~blackheart.scan.model.ScanRule`. The
``Generic`` pack (secrets, debug flags) runs on every file.

A flag is a lead, never a finding.
"""

from __future__ import annotations

from .model import GENERIC, ScanRule


def _r(
    name: str,
    category: str,
    severity: str,
    languages: tuple[str, ...],
    pattern: str,
    guard: str = "",
    guard_lines: int = 0,
    body_requires: str = "",
    rationale: str = "",
    question: str = "",
    match_filter=None,
) -> ScanRule:
    return ScanRule(
        name=name,
        category=category,
        severity=severity,
        languages=languages,
        pattern=pattern,
        guard=guard,
        guard_lines=guard_lines,
        body_requires=body_requires,
        rationale=rationale,
        question=question,
        match_filter=match_filter,
    )


# ---------------------------------------------------------------------------
# Solidity (the deep pass is `blackheart ingest`; these are the high-signal
# shapes an operator should never miss even without the full model).
# ---------------------------------------------------------------------------

_SOLIDITY: tuple[ScanRule, ...] = (
    _r("sol-fabricated-collateral", "unbacked-debt", "high", ("Solidity",),
       r"collateral\s*\[[^\]]*\]\s*\+=",
       guard=r"transferFrom|safeTransferFrom|\.transfer\s*\(|balanceOf",
       guard_lines=3,
       rationale="A collateral credit that does not move the asset in lets an account "
                 "borrow against collateral the market never received (a phantom / "
                 "attested / IOU deposit); the debt is real and the backing is not.",
       question="Does this collateral write require the asset to actually arrive, or "
                "can I credit collateral from nothing and borrow against it?"),
    _r("sol-wash-trade-reward", "reward-manipulation", "medium", ("Solidity",),
       r"\bvolume\s*\[[^\]]*\]\s*\+=",
       guard=r"fee|feeRate|fee_rate|feeBps|fee_bps|\.fee\b",
       guard_lines=3,
       rationale="A reward accrued on gross volume with no cost lets a wash trade "
                 "(net-zero exposure) farm a reward that no real activity backs; the "
                 "reward exceeds the fees paid.",
       question="Is the reward based on volume a round trip can inflate for free, or "
                "on cost/exposure I actually bear?"),
    _r("sol-tx-origin", "auth-bypass", "medium", ("Solidity",),
       r"\btx\.origin\b",
       rationale="tx.origin authorizes the transaction's origin, not the caller; a phishing contract can relay the call.",
       question="Can an attacker relay a call through a victim so tx.origin passes the check?"),
    _r("sol-delegatecall", "cross-contract", "medium", ("Solidity",),
       r"\.delegatecall\s*\(",
       rationale="delegatecall executes foreign code in this contract's storage; a controllable target is arbitrary write.",
       question="Can an attacker control the delegatecall target or calldata?"),
    _r("sol-selfdestruct", "denial-of-service", "medium", ("Solidity",),
       r"\bselfdestruct\s*\(",
       rationale="selfdestruct can permanently disable a contract and change its balance semantics.",
       question="Can an unprivileged caller reach selfdestruct, directly or through an upgrade?"),
    _r("sol-low-level-call", "state-inconsistency", "low", ("Solidity",),
       r"\.(?:call|callcode)\s*(?:\.\s*(?:gas|value)\s*\([^)]*\)\s*)*"
       r"(?:\{[^}]*\}\s*)?\(",
       rationale="A low-level call returns a bool that is easy to ignore; a failed call then looks like success.",
       question="Is the return value checked, and can the callee reenter or fail silently?"),
    _r("sol-unlimited-approval", "asset-theft", "medium", ("Solidity",),
       r"\.approve\s*\(\s*[^,]+,\s*(?:type\(uint256\)\.max|2\s*\*\*\s*256|uint256\(-1\)|0x[fF]{64})",
       rationale="An unlimited approval lets a compromised or malicious spender drain the balance.",
       question="Can the spender be changed, or the approval reused, to move more than intended?"),
    _r("sol-timestamp-dependence", "ordering-timing", "low", ("Solidity",),
       # Fire only where the timestamp GATES a decision -- a comparison or a
       # require/if/while/assert condition ("a deadline or price that depends on
       # it"). Merely recording `x = block.timestamp` (a default timestamp, a
       # model-update stamp, an event argument) is not gameable, and was 58 false
       # leads on a real protocol; a timestamp read only in arithmetic is left to
       # the model, not this low static rule.
       (r"(?:[<>]=?|==|!=)\s*[^;{}]*?\bblock\.timestamp\b"
        r"|\bblock\.timestamp\b\s*(?:[<>]=?|==|!=)"
        r"|\b(?:require|if|while|assert)\s*\([^;{}]*\bblock\.timestamp\b"),
       rationale="A validator can nudge block.timestamp within a window; a deadline or price that depends on it is gameable.",
       question="Can a validator shift the timestamp enough to cross the boundary that matters?"),
    _r("sol-gasprice", "ordering-timing", "low", ("Solidity",),
       r"\btx\.gasprice\b",
       rationale="tx.gasprice is set by the transaction, so a check on it can be gamed by the caller.",
       question="Can the caller choose gasprice to satisfy the check?"),
    _r("sol-weak-randomness", "info-disclosure", "medium", ("Solidity",),
       r"\bblock\.(?:difficulty|prevrandao|blockhash)\b",
       rationale="Block fields are public and miner-influenced; a value derived from them is predictable.",
       question="Can an attacker predict or bias the derived value before acting?"),
    _r("sol-unguarded-mint", "access-control", "high", ("Solidity",),
       r"function\s+mint\s*\(",
       guard=r"onlyOwner|onlyMinter|onlyRole|hasRole|_checkRole|_checkOwner|require\s*\(\s*msg\.sender",
       guard_lines=2,
       rationale="A mint reachable by any caller inflates supply at will, a direct loss to holders.",
       question="Can I call mint directly and create tokens for myself?"),
    _r("sol-unguarded-owner-setter", "access-control", "high", ("Solidity",),
       r"function\s+(?:setOwner|transferOwnership|setAdmin|changeOwner|updateOwner|setOperator)\s*\(",
       guard=r"onlyOwner|onlyAdmin|onlyRole|hasRole|_checkOwner|require\s*\(\s*msg\.sender",
       guard_lines=2,
       rationale="An ownership transfer reachable by any caller is a takeover of every privileged path.",
       question="Can I call this setter directly and become the owner?"),
    _r("sol-stored-rate-settlement", "oracle-manipulation", "high", ("Solidity",),
       r"(?<!\bpublic )\b(?:stored|last|cached|saved)[A-Za-z]*(?:Price|Rate|price|rate)\b",
       guard=r"deviation|maxDeviation|twap|chainlink|latestRoundData|heartbeat"
             r"|=\s*[A-Za-z_]*[Ll]ive[A-Za-z_]*\s*\(",
       guard_lines=1,
       rationale="A rate cached earlier and read at settlement can be stale while a "
                 "flash loan moves the live rate; the depositor buys the claim at the "
                 "old price and the existing holders absorb the difference.",
       question="Can I move the live rate and settle at this stored one before it is "
                "refreshed, and is there a deviation bound?"),
    _r("sol-silent-aggregate-update", "accounting-manipulation", "high", ("Solidity",),
       r"\b(?:total|pool|aggregate|global)[A-Za-z]*(?:Debt|Deposits?|Supply|Borrows?|Balance)"
       r"\b[^;\n]*=[^;\n]*\?[^;\n]*-[^;\n]*:\s*0",
       guard=r"revert|require\s*\(|throw",
       guard_lines=1,
       rationale="An aggregate that would go negative is clamped to zero instead of "
                 "reverting, so the per-account ledger and the pool's total diverge; "
                 "a rate that divides by the aggregate then explodes and the inflated "
                 "claim is accepted as collateral (the EVAA Main Pool, December 2026).",
       question="When this aggregate update cannot be applied, does the whole "
                "operation revert, or does the caller keep its own write?"),
    _r("sol-uncapped-utilisation-rate", "accounting-manipulation", "high", ("Solidity",),
       r"\b(?:interestRate|borrowRate|rate|apr|apy)[A-Za-z]*\s*=\s*[^;\n]*"
       r"(?:totalBorrows|totalDebt|borrowed|utilization|utilisation|debt)[^;\n]*"
       r"/[^;\n]*(?:totalDeposits|deposits|totalSupply|cash|liquidity)",
       guard=r"Math\.min|\bmin\s*\(|MAX_RATE|maxRate|RATE_CAP|\bcap\b",
       guard_lines=1,
       rationale="A rate derived from utilisation with no ceiling returns an unbounded "
                 "value when the deposit total is driven near zero, so a small claim is "
                 "valued as enormous collateral.",
       question="Is this rate bounded above, and is the denominator bounded below?"),
    _r("sol-paymaster-nonce", "replay-forgery", "high", ("Solidity",),
       r"function\s+validatePaymasterUserOp\s*\(",
       guard=r"usedNonce|consumed|usedOp|opHash\s*\]|_validateAndUpdateNonce"
             r"|nonces\s*\[|validUntil",
       guard_lines=25,
       rationale="A paymaster that validates a user operation without consuming its "
                 "nonce pays for the same operation every time a bundler includes it.",
       question="Does this paymaster consume the operation nonce, and is the "
                "operation hash bound to one settlement?"),
    _r("sol-7702-delegate-execute", "auth-bypass", "high", ("Solidity",),
       r"function\s+execute\s*\(\s*address\s+\w+\s*,\s*uint256\s+\w+\s*,"
       r"\s*bytes\s+(?:calldata|memory)\s+\w+",
       guard=r"msg\.sender\s*==\s*address\s*\(\s*this\s*\)|onlyOwner|onlyAdmin"
             r"|_checkOwner|isValidSignature|_isAuthorized",
       guard_lines=8,
       rationale="Under EIP-7702 this code runs in an EOA's context, so an execute() "
                 "with no caller binding lets any delegate spend the account's balance.",
       question="Can a delegate reach this execute() without the account owner's "
                "per-transaction consent?"),
    _r("sol-transient-guard", "callback-reentrancy", "high", ("Solidity",),
       r"\btstore\s*\(",
       guard=r"nonReentrant|_nonReentrantBefore|ReentrancyGuard",
       guard_lines=12,
       rationale="A reentrancy guard written with tstore is cleared at the end of the "
                 "transaction, so releasing it before the external call returns re-opens "
                 "the function to a callback.",
       question="Is the transient guard held for the whole call, or released before the "
                "external call returns?"),
    _r("sol-sequencer-uptime", "oracle-manipulation", "high", ("Solidity",),
       r"latestRoundData\s*\(",
       guard=r"sequencerUptime|uptimeFeed|sequencerUp|gracePeriod",
       guard_lines=12,
       rationale="On an L2 the oracle's answer can be stale because the sequencer was "
                 "down; a read with no uptime feed liquidates on a value from before "
                 "the outage.",
       question="Does this read check the sequencer uptime feed and the grace period "
                "after it comes back?"),
    _r("sol-tick-oracle", "oracle-manipulation", "high", ("Solidity",),
       r"\bslot0\s*\(|\btickBitmap\b",
       guard=r"twap|observe\s*\(|secondsAgo|consult\s*\(",
       guard_lines=6,
       rationale="A concentrated-liquidity spot price is moved cheaply by a swap "
                 "across tick ranges, so a consumer that reads it values collateral at "
                 "a price the attacker set.",
       question="Is the price a lagging average, or the spot a single swap can move?"),
    _r("sol-bridge-proof", "cross-chain-replay", "high", ("Solidity",),
       r"function\s+(?:claim|process|execute|receive)[A-Za-z0-9_]*\s*\([^)]*"
       r"bytes32\s+\w*[Rr]oot",
       guard=r"sourceChain|chainId\s*==|root\s*!=\s*0|verify|isValidProof"
             r"|_verifyMessage",
       guard_lines=10,
       rationale="A destination that credits a message without binding it to a source "
                 "chain, a non-zero root and the payload hash pays for messages that "
                 "were never proved (the Nomad shape).",
       question="Is the credited message bound to a real source-chain event, or can any "
                "caller submit an arbitrary proof?"),
    _r("sol-native-yield-mint", "unbacked-debt", "high", ("Solidity",),
       r"function\s+(?:accrue|harvest|mintYield|claimYield|distributeYield|accrueYield)"
       r"[A-Za-z0-9_]*\s*\(",
       guard=r"(?:require|assert|if)\s*\([^;]{0,120}(?:backing|reserve|surplus|collateral)",
       guard_lines=10,
       rationale="A native-yield module that raises supply without checking a realised "
                 "reserve surplus creates tokens no asset backs; if the bridge credits "
                 "them they leave the chain.",
       question="Does this mint require backing, and does the bridge burn or lock the "
                "supply before crediting the destination?"),
    _r("sol-unchecked-send", "silent-transfer-failure", "medium", ("Solidity",),
       r"\.send\s*\(",
       guard=r"(?:require\s*\(\s*[^;]*\.send|if\s*\(\s*!\s*[^;]*\.send|=\s*[^;]*\.send)",
       guard_lines=2,
       rationale="send returns a bool; ignoring it makes a failed transfer look like success.",
       question="Is the send's return value checked, and can the recipient force it to fail?"),
    _r("sol-proxy-init", "privilege-escalation", "high", ("Solidity",),
       r"function\s+(?:initialize|init)\s*\(",
       guard=r"initializer|reinitializer|onlyOwner|onlyAdmin|_disableInitializers|require\s*\(\s*msg\.sender",
       guard_lines=2,
       rationale="A public initializer with no initializer guard can be front-run to take the proxy.",
       question="Can I initialize this contract first and become its admin?"),
    _r("sol-oracle-staleness", "oracle-manipulation", "medium", ("Solidity",),
       r"latestRoundData\s*\(",
       guard=r"updatedAt|answeredInRound|heartbeat|staleness|maxDelay|maxAge",
       guard_lines=2,
       rationale="A price read with no freshness check accepts a stale or incomplete round.",
       question="Can I act while the feed is stale or the round is incomplete?"),
    _r("sol-flashloan-callback", "cross-contract", "high", ("Solidity",),
       r"function\s+(?:executeOperation|onFlashLoan|uniswapV2Call|uniswapV3FlashCallback|receiveFlashLoan|flashLoanCallback)\s*\(",
       guard=r"msg\.sender\s*==|onlyLender|onlyPool|require\s*\(\s*msg\.sender",
       guard_lines=3,
       rationale="A flash-loan callback with no caller check lets anyone invoke the lender's logic directly.",
       question="Can I call this callback directly, without taking a loan?"),
    _r("sol-call-out-no-guard", "callback-reentrancy", "medium", ("Solidity",),
       r"\b(?:external|public)\b(?=[^;\n]*$)",
       # A reentrancy guard, a read-only function, or an access modifier: a
       # function only an owner/role/bridge can call is not reachable by the
       # unprivileged attacker this rule asks about. The trade-off is named in
       # docs/SCAN.md: a modifier named ``only*`` that gates a *state condition*
       # (``onlyWhenPaused``) is a declared false negative.
       guard=(r"nonReentrant|ReentrancyGuard|_status\b|_entered\b|_locked\b|mutex"
              r"|\bview\b|\bpure\b|\bonly[A-Z]\w*|\binitializer\b|\breinitializer\b"
              # OZ AccessManaged's role gate: a `restricted` function is reached
              # only by an authorized role, so it is not the unprivileged surface
              # this rule asks about (SaabFi's restricted setters were 4 leads).
              r"|\brestricted\b"
              # A comparison against an address state variable (owner, devaddr,
              # governance) is an access check wherever it is spelled; the
              # `only*` form above is not the only spelling in the wild.
              r"|require\s*\(\s*msg\.sender\s*=="
              r"|if\s*\(\s*msg\.sender\s*!=\s*(?!address\s*\(\s*0\s*\))"),
       guard_lines=2,
       # The header says nothing about whether the function hands control to a
       # callee *and then* keeps writing, which is the shape a re-entrant callee
       # exploits. The body must call out and a write must follow the call --
       # checks-effects-interactions is the safe pattern and is not a lead.
       body_requires=(
           r"(?:\.\s*(?:call|delegatecall|staticcall|send|transfer|transferFrom)\s*[\{(]"
           r"|\b(?!(?:abi|msg|block|tx|type|super|address|payable|"
           r"string|bytes|uint\d*|int\d*|bool)\b\.)"
           r"[A-Za-z_]\w*\.[A-Za-z_]\w*\s*\()"
           r"[\s\S]*?"
           r"(?:[;{}\s](?:self\.)?[A-Za-z_]\w*(?:\s*\[[^\]]*\])?\s*"
           r"(?:\+|-|\*|/|\||&|<<|>>)?=(?!=)"
           r"|(?:\+\+|--)\s*(?:self\.)?[A-Za-z_]\w*"
           r"|\b(?:self\.)?[A-Za-z_]\w*(?:\s*\[[^\]]*\])?\s*(?:\+\+|--)"
           r"|\bdelete\s+"
           r"|\.(?:push|pop)\s*\("
           r"|\b_?(?:mint|burn|set|update|write|store|credit|debit|transferOwnership)"
           r"[A-Za-z_]*\s*\()"
       ),
       rationale="An external function that calls out and keeps writing state without a reentrancy guard can be re-entered between the call and the write.",
       question="Can the callee re-enter this function and observe or corrupt the state it has not finished writing?"),
    _r("sol-call-value-no-guard", "callback-reentrancy", "high", ("Solidity",),
       r"\.call\s*\{\s*value\s*:",
       guard=r"nonReentrant|ReentrancyGuard",
       guard_lines=4,
       rationale="A value-carrying low-level call hands control to the recipient before state settles.",
       question="Can the recipient re-enter before this call's state changes are written?"),
)

# ---------------------------------------------------------------------------
# Vyper
# ---------------------------------------------------------------------------

_VYPER: tuple[ScanRule, ...] = (
    _r("vy-missing-nonreentrant", "callback-reentrancy", "medium", ("Vyper",),
       r"^\s*@external\b",
       # A view cannot be re-entered into a state change, and a guarded function
       # already says so.
       guard=r"@nonreentrant|@view|@pure",
       guard_lines=3,
       # Only a function that hands control to something it does not own can be
       # re-entered; an interface stub or a pure setter cannot. Without this the
       # rule fired on every ``@external`` (842 leads on crvUSD, 270 of them in
       # ``interfaces/``).
       body_requires=(r"raw_call\s*\(|\bsend\s*\(|\bextcall\b|\bstaticcall\b"
                      r"|(?<![\w.])(?!self\.)[A-Za-z_]\w*\.[A-Za-z_]\w*\s*\("),
       rationale="An external function that calls out without @nonreentrant can be re-entered before state settles.",
       question="Can the callee re-enter this external function and observe stale state?"),
    _r("vy-raw-call", "cross-contract", "medium", ("Vyper",),
       r"\braw_call\s*\(",
       rationale="raw_call forwards arbitrary calldata; an attacker-controlled target is an arbitrary call.",
       question="Can an attacker control the target or calldata of the raw_call?"),
    _r("vy-send", "silent-transfer-failure", "low", ("Vyper",),
       r"\bsend\s*\(",
       rationale="send forwards a fixed gas stipend; a contract recipient can fail and the failure is easy to miss.",
       question="Is the send result checked, and can the recipient block or reenter?"),
    _r("vy-selfdestruct", "denial-of-service", "medium", ("Vyper",),
       r"\bselfdestruct\s*\(",
       rationale="selfdestruct can permanently disable the contract.",
       question="Can an unprivileged caller reach selfdestruct?"),
    _r("vy-timestamp-dependence", "ordering-timing", "low", ("Vyper",),
       r"\bblock\.timestamp\b",
       rationale="A validator can nudge block.timestamp within a window.",
       question="Can the timestamp be shifted across the boundary that matters?"),
    _r("vy-owner-write", "access-control", "medium", ("Vyper",),
       r"\bself\.owner\s*=",
       guard=r"assert\s*\(\s*msg\.sender\s*==\s*self\.owner",
       guard_lines=2,
       rationale="A write to self.owner without an explicit caller check is an ownership takeover.",
       question="Can an unprivileged caller set self.owner?"),
    _r("vy-create-forwarder", "cross-contract", "low", ("Vyper",),
       r"\bcreate_forwarder_to\b",
       rationale="A forwarder proxy delegates to a target; a wrong target is arbitrary execution.",
       question="Can an attacker influence the forwarder's target?"),
)

# ---------------------------------------------------------------------------
# Move (Aptos / Sui)
# ---------------------------------------------------------------------------

_MOVE: tuple[ScanRule, ...] = (
    _r("move-public-friend", "access-control", "low", ("Move",),
       r"\bpublic\s*\(\s*friend\s*\)",
       rationale="public(friend) widens the callable surface beyond the module; a friend can be added later.",
       question="Can a friend module be added or abused to reach this entry point?"),
    _r("move-public-script", "access-control", "medium", ("Move",),
       r"\bpublic\s*\(\s*script\s*\)",
       rationale="public(script) is callable by any script, so it is the attacker-reachable surface.",
       question="What can an ordinary script do through this entry function?"),
    _r("move-signer-no-assert", "auth-bypass", "medium", ("Move",),
       r"\bsigner::address_of\s*\(",
       guard=r"assert!",
       guard_lines=2,
       rationale="Reading a signer's address is not authorization; without an assert the signer can be anyone.",
       question="Is the signer's address checked against the owner before the privileged write?"),
    _r("move-borrow-global", "state-inconsistency", "medium", ("Move",),
       r"\b(?:borrow_global_mut|move_from)\s*(?:<|::)",
       guard=r"\bexists\s*<",
       rationale="borrow_global_mut/move_from abort if the resource is absent; an unchecked path is a DoS or a wrong-resource write.",
       question="Is the resource's existence checked before it is borrowed or moved?"),
    _r("move-abort", "denial-of-service", "low", ("Move",),
       r"\babort\s+\w",
       rationale="An abort on a reachable path is a denial of service for that path.",
       question="Can an attacker trigger this abort on a path other users depend on?"),
    _r("move-vector-push", "denial-of-service", "low", ("Move",),
       r"\bvector::push_back\b",
       rationale="An unbounded vector grows with attacker input and can exhaust gas.",
       question="Is the vector bounded before the push?"),
    _r("move-coin-split", "accounting-manipulation", "medium", ("Move",),
       r"\b(?:coin::split|balance::split|coin::extract)\b",
       rationale="Splitting a coin/balance moves value; a wrong amount or recipient is a direct loss.",
       question="Can the attacker choose the amount or recipient of the split?"),
    _r("move-capability", "privilege-escalation", "medium", ("Move",),
       r"\bCapability\b",
       rationale="A capability token is authority; leaking or forging one escalates privilege.",
       question="Can an attacker obtain or reuse a capability they should not hold?"),
    _r("move-test-only", "info-disclosure", "info", ("Move",),
       r"#\[test_only\]",
       rationale="test_only code is not production; a helper it exposes may be assumed safe.",
       question="Is any test-only helper reachable in production?"),
    _r("move-friend", "access-control", "low", ("Move",),
       r"^\s*friend\s+\w",
       rationale="A friend declaration grants a module access to internals.",
       question="Can the friend module be upgraded or abused to reach the internals?"),
)

# ---------------------------------------------------------------------------
# Cairo
# ---------------------------------------------------------------------------

_CAIRO: tuple[ScanRule, ...] = (
    _r("cairo-external", "access-control", "low", ("Cairo",),
       r"#\[external",
       rationale="An external entry point is the attacker-reachable surface.",
       question="What can an unprivileged caller do through this external function?"),
    _r("cairo-l1-handler", "cross-chain-replay", "medium", ("Cairo",),
       r"#\[l1_handler\]",
       rationale="An L1 handler trusts a message from L1; a missing sender or nonce check is a replay or forgery.",
       question="Is the L1 sender and message nonce verified before the handler acts?"),
    _r("cairo-panic", "denial-of-service", "low", ("Cairo",),
       r"\bpanic!\s*\(|\bpanic_with_felt252\b",
       rationale="A panic on a reachable path is a denial of service for that path.",
       question="Can an attacker trigger this panic on a path other users depend on?"),
    _r("cairo-call-contract", "cross-contract", "medium", ("Cairo",),
       r"\bcall_contract_syscall\b|\blibrary_call\b",
       rationale="A cross-contract call with an attacker-controlled target is arbitrary execution.",
       question="Can the attacker control the callee or calldata?"),
    _r("cairo-caller", "auth-bypass", "medium", ("Cairo",),
       r"\bget_caller_address\s*\(",
       guard=r"\bassert\b",
       guard_lines=2,
       rationale="Reading the caller is not authorization; without an assert the caller can be anyone.",
       question="Is the caller checked against the owner before the privileged write?"),
    _r("cairo-storage-write", "state-inconsistency", "low", ("Cairo",),
       r"self\.\w+\.write\s*\(",
       rationale="A storage write is the state change an attacker wants to steer.",
       question="Can an unprivileged caller reach this write with attacker-chosen values?"),
    _r("cairo-unwrap", "denial-of-service", "low", ("Cairo",),
       r"\.unwrap\s*\(\)|\.expect\s*\(",
       rationale="An unwrap/expect panics on the error path.",
       question="Can an attacker make the unwrap fail on a path other users depend on?"),
    _r("cairo-syscall", "cross-contract", "low", ("Cairo",),
       r"\bsyscall\b",
       rationale="A raw syscall bypasses the typed interface and its checks.",
       question="Can an attacker influence the syscall's arguments?"),
)

# ---------------------------------------------------------------------------
# JavaScript / TypeScript
# ---------------------------------------------------------------------------

_JS: tuple[ScanRule, ...] = (
    _r("js-eval", "state-inconsistency", "high", ("JavaScript/TypeScript",),
       r"\beval\s*\(",
       rationale="eval executes attacker-influenced text as code.",
       question="Can an attacker control any part of the evaluated string?"),
    _r("js-new-function", "state-inconsistency", "high", ("JavaScript/TypeScript",),
       r"new\s+Function\s*\(",
       rationale="new Function compiles a string into code, the same risk as eval.",
       question="Can an attacker control the function body?"),
    _r("js-child-process", "state-inconsistency", "high", ("JavaScript/TypeScript",),
       r"require\(\s*['\"]child_process['\"]\s*\)|from\s+['\"]child_process['\"]|execSync\s*\(",
       rationale="Spawning a process with attacker-influenced arguments is command injection.",
       question="Can an attacker control any argument to the spawned process?"),
    _r("js-shell-true", "state-inconsistency", "high", ("JavaScript/TypeScript",),
       r"shell\s*:\s*true",
       rationale="shell:true passes the command through a shell, enabling injection.",
       question="Can an attacker control the command string?"),
    _r("js-innerhtml", "info-disclosure", "medium", ("JavaScript/TypeScript",),
       r"innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\(",
       rationale="Writing attacker-influenced HTML is cross-site scripting.",
       question="Can an attacker control any part of the HTML?"),
    _r("js-jwt-decode", "token-audience-confusion", "high", ("JavaScript/TypeScript",),
       r"jwt\.decode\s*\(",
       guard=r"jwt\.verify",
       rationale="jwt.decode does not verify the signature; trusting its claims is an auth bypass.",
       question="Is the token verified, or is an unverified decode trusted?"),
    _r("js-weak-hash", "info-disclosure", "medium", ("JavaScript/TypeScript",),
       r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]",
       rationale="MD5/SHA-1 are broken for security use.",
       question="Is the hash used for a security property (integrity, password, signature)?"),
    _r("js-math-random", "info-disclosure", "medium", ("JavaScript/TypeScript",),
       r"Math\.random\s*\(",
       rationale="Math.random is not cryptographically secure; a token or nonce from it is predictable.",
       question="Is the random value used for a security decision?"),
    _r("js-tls-verify", "info-disclosure", "high", ("JavaScript/TypeScript",),
       r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED",
       rationale="Disabling certificate verification enables a man-in-the-middle.",
       question="Can an attacker position themselves between the client and the server?"),
    _r("js-cors-wildcard", "cors-credential-leak", "medium", ("JavaScript/TypeScript",),
       r"cors\s*\(\s*\{\s*origin\s*:\s*['\"]\*",
       rationale="A wildcard CORS origin with credentials leaks authenticated responses.",
       question="Does the endpoint return credentialed data with a wildcard origin?"),
    _r("js-proto-pollution", "state-inconsistency", "high", ("JavaScript/TypeScript",),
       r"__proto__|constructor\.prototype|Object\.assign\(\s*\w+\s*,\s*req\.(?:body|query|params)",
       rationale="Merging attacker input into an object can pollute Object.prototype.",
       question="Can an attacker inject __proto__ through the merged input?"),
    _r("js-ssrf", "access-control", "high", ("JavaScript/TypeScript",),
       r"(?:fetch|axios\.(?:get|post|put)|http\.request)\s*\(\s*(?:req\.|params\.|query\.|body\.)",
       rationale="Fetching an attacker-chosen URL is server-side request forgery.",
       question="Can an attacker choose the URL or its host?"),
    _r("js-path-traversal", "access-control", "high", ("JavaScript/TypeScript",),
       r"fs\.(?:readFile|writeFile|createReadStream|readFileSync)\s*\(\s*(?:req\.|params\.|query\.)",
       rationale="A filesystem path from attacker input enables traversal.",
       question="Can an attacker escape the intended directory with ../ or an absolute path?"),
    _r("js-open-redirect", "access-control", "medium", ("JavaScript/TypeScript",),
       r"res\.redirect\s*\(\s*(?:req\.|params\.|query\.)",
       rationale="Redirecting to an attacker-chosen URL enables phishing and token leakage.",
       question="Can an attacker choose the redirect target?"),
    _r("js-sql-injection", "state-inconsistency", "high", ("JavaScript/TypeScript",),
       r"(?:query|execute)\s*\(\s*[`'\"].*\$\{",
       rationale="Interpolating input into SQL is injection.",
       question="Can an attacker control any interpolated value?"),
    _r("js-hardcoded-secret", "info-disclosure", "medium", ("JavaScript/TypeScript",),
       r"(?:api[_-]?key|secret|token|password)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]",
       rationale="A secret in source is exposed to anyone with the repository.",
       question="Is the secret live, and can it be rotated?"),
)

# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------

_PYTHON: tuple[ScanRule, ...] = (
    _r("py-eval", "state-inconsistency", "high", ("Python",),
       r"\beval\s*\(",
       guard=r"ast\.literal_eval",
       rationale="eval executes attacker-influenced text as code.",
       question="Can an attacker control any part of the evaluated string?"),
    _r("py-exec", "state-inconsistency", "high", ("Python",),
       r"\bexec\s*\(",
       rationale="exec executes attacker-influenced text as code.",
       question="Can an attacker control the executed string?"),
    _r("py-pickle", "state-inconsistency", "high", ("Python",),
       r"\bpickle\.loads?\s*\(",
       rationale="Unpickling untrusted data executes arbitrary code.",
       question="Can an attacker supply the pickled data?"),
    _r("py-yaml-load", "state-inconsistency", "high", ("Python",),
       r"yaml\.load\s*\(",
       guard=r"SafeLoader|safe_load",
       rationale="yaml.load with the default loader can construct arbitrary objects.",
       question="Can an attacker supply the YAML, and is the loader safe?"),
    _r("py-subprocess-shell", "state-inconsistency", "high", ("Python",),
       r"subprocess\.\w+\s*\([^)]*shell\s*=\s*True|os\.system\s*\(|os\.popen\s*\(",
       rationale="A shell with attacker-influenced arguments is command injection.",
       question="Can an attacker control any part of the command?"),
    _r("py-requests-verify", "info-disclosure", "high", ("Python",),
       r"verify\s*=\s*False",
       rationale="Disabling TLS verification enables a man-in-the-middle.",
       question="Can an attacker position themselves between the client and the server?"),
    _r("py-weak-hash", "info-disclosure", "medium", ("Python",),
       r"hashlib\.(?:md5|sha1)\s*\(",
       rationale="MD5/SHA-1 are broken for security use.",
       question="Is the hash used for a security property?"),
    _r("py-random-secret", "info-disclosure", "medium", ("Python",),
       r"random\.(?:random|randint|choice|token|getrandbits)\s*\(",
       guard=r"secrets\.",
       rationale="random is not cryptographically secure; a token from it is predictable.",
       question="Is the random value used for a security decision?"),
    _r("py-sql-injection", "state-inconsistency", "high", ("Python",),
       r"execute\s*\(\s*f?['\"].*(?:SELECT|INSERT|UPDATE|DELETE)",
       guard=r"execute\s*\([^,]+,\s*[\(\[]",
       rationale="Interpolating input into SQL is injection.",
       question="Can an attacker control any interpolated value?"),
    _r("py-debug", "info-disclosure", "medium", ("Python",),
       r"DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True",
       rationale="Debug mode exposes stack traces, settings and sometimes an interactive console.",
       question="Is debug mode reachable in production?"),
    _r("py-hardcoded-secret", "info-disclosure", "medium", ("Python",),
       r"(?:api_key|secret|token|password)\s*=\s*['\"][A-Za-z0-9_\-]{16,}['\"]",
       rationale="A secret in source is exposed to anyone with the repository.",
       question="Is the secret live, and can it be rotated?"),
    _r("py-ssrf", "access-control", "high", ("Python",),
       r"requests\.(?:get|post|put)\s*\(\s*(?:request\.|params\.)",
       rationale="Fetching an attacker-chosen URL is server-side request forgery.",
       question="Can an attacker choose the URL or its host?"),
    _r("py-path-traversal", "access-control", "high", ("Python",),
       r"open\s*\(\s*(?:request\.|params\.)",
       rationale="A filesystem path from attacker input enables traversal.",
       question="Can an attacker escape the intended directory?"),
    _r("py-template-injection", "state-inconsistency", "high", ("Python",),
       r"render_template_string\s*\(|Template\s*\(.*request",
       rationale="Rendering an attacker-influenced template is server-side template injection.",
       question="Can an attacker control the template source?"),
)

# ---------------------------------------------------------------------------
# C / C++
# ---------------------------------------------------------------------------

_CPP: tuple[ScanRule, ...] = (
    _r("c-strcpy", "state-inconsistency", "high", ("C/C++",),
       r"\bstrcpy\s*\(",
       rationale="strcpy has no bound and overflows the destination.",
       question="Can an attacker control the source length?"),
    _r("c-strcat", "state-inconsistency", "high", ("C/C++",),
       r"\bstrcat\s*\(",
       rationale="strcat has no bound and overflows the destination.",
       question="Can an attacker control the appended length?"),
    _r("c-sprintf", "state-inconsistency", "high", ("C/C++",),
       r"\bsprintf\s*\(",
       rationale="sprintf has no bound and overflows the destination.",
       question="Can an attacker control any formatted value's length?"),
    _r("c-gets", "state-inconsistency", "high", ("C/C++",),
       r"\bgets\s*\(",
       rationale="gets reads an unbounded line into a fixed buffer.",
       question="Can an attacker supply a long line?"),
    _r("c-system", "state-inconsistency", "high", ("C/C++",),
       r"\bsystem\s*\(|\bpopen\s*\(",
       rationale="A shell command with attacker-influenced text is command injection.",
       question="Can an attacker control any part of the command?"),
    _r("c-memcpy", "state-inconsistency", "medium", ("C/C++",),
       r"\bmemcpy\s*\(",
       rationale="memcpy with an attacker-chosen length can overflow the destination.",
       question="Is the length bounded by the destination size?"),
    _r("c-format-string", "info-disclosure", "medium", ("C/C++",),
       r"\bprintf\s*\(\s*[A-Za-z_]\w*\s*\)",
       rationale="Passing a variable as the format string is a format-string vulnerability.",
       question="Can an attacker control the format string?"),
    _r("c-rand", "info-disclosure", "medium", ("C/C++",),
       r"\b(?:rand|srand)\s*\(",
       rationale="rand is not cryptographically secure; a token from it is predictable.",
       question="Is the random value used for a security decision?"),
    _r("c-alloca", "denial-of-service", "medium", ("C/C++",),
       r"\balloca\s*\(",
       rationale="alloca with an attacker-chosen size can exhaust the stack.",
       question="Can an attacker control the allocation size?"),
    _r("c-mktemp", "info-disclosure", "medium", ("C/C++",),
       r"\bmktemp\s*\(",
       rationale="mktemp is racy and can return a path an attacker already controls.",
       question="Can an attacker win the race to create the file?"),
    _r("c-scanf", "state-inconsistency", "medium", ("C/C++",),
       r"\bscanf\s*\(\s*\"%s\"",
       rationale="scanf %s has no bound and overflows the destination.",
       question="Can an attacker supply a long token?"),
)

# ---------------------------------------------------------------------------
# Java
# ---------------------------------------------------------------------------

_JAVA: tuple[ScanRule, ...] = (
    _r("java-runtime-exec", "state-inconsistency", "high", ("Java",),
       r"Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\(",
       rationale="A process with attacker-influenced arguments is command injection.",
       question="Can an attacker control any argument to the process?"),
    _r("java-deserialization", "state-inconsistency", "high", ("Java",),
       r"ObjectInputStream|\.readObject\s*\(",
       rationale="Java deserialization of untrusted data can execute arbitrary code.",
       question="Can an attacker supply the serialized data?"),
    _r("java-sql-injection", "state-inconsistency", "high", ("Java",),
       r"createStatement\s*\(\)|executeQuery\s*\(\s*[^)]*\+",
       rationale="Concatenating input into SQL is injection.",
       question="Can an attacker control any concatenated value?"),
    _r("java-weak-hash", "info-disclosure", "medium", ("Java",),
       r"MessageDigest\.getInstance\s*\(\s*\"(?:MD5|SHA-1)\"",
       rationale="MD5/SHA-1 are broken for security use.",
       question="Is the hash used for a security property?"),
    _r("java-random", "info-disclosure", "medium", ("Java",),
       r"new\s+Random\s*\(|Math\.random\s*\(",
       rationale="java.util.Random is not cryptographically secure.",
       question="Is the random value used for a security decision?"),
    _r("java-xml-decoder", "state-inconsistency", "high", ("Java",),
       r"XMLDecoder",
       rationale="XMLDecoder of untrusted XML can execute arbitrary code.",
       question="Can an attacker supply the XML?"),
    _r("java-class-for-name", "state-inconsistency", "medium", ("Java",),
       r"Class\.forName\s*\(",
       rationale="Loading an attacker-chosen class name can reach unexpected code.",
       question="Can an attacker control the class name?"),
    _r("java-ldap", "state-inconsistency", "medium", ("Java",),
       r"InitialDirContext|\.search\s*\(",
       rationale="An LDAP query built from input is LDAP injection.",
       question="Can an attacker control the filter or base DN?"),
    _r("java-hardcoded-secret", "info-disclosure", "medium", ("Java",),
       r"(?:apiKey|secret|token|password)\s*=\s*\"[A-Za-z0-9_\-]{16,}\"",
       rationale="A secret in source is exposed to anyone with the repository.",
       question="Is the secret live, and can it be rotated?"),
)

# ---------------------------------------------------------------------------
# PHP
# ---------------------------------------------------------------------------

_PHP: tuple[ScanRule, ...] = (
    _r("php-eval", "state-inconsistency", "high", ("PHP",),
       r"\beval\s*\(",
       rationale="eval executes attacker-influenced text as code.",
       question="Can an attacker control the evaluated string?"),
    _r("php-system", "state-inconsistency", "high", ("PHP",),
       r"\b(?:system|exec|shell_exec|passthru|popen)\s*\(",
       rationale="A shell command with attacker-influenced text is command injection.",
       question="Can an attacker control any part of the command?"),
    _r("php-include", "access-control", "high", ("PHP",),
       r"\b(?:include|require)(?:_once)?\s*\(\s*\$",
       rationale="Including an attacker-chosen path can execute uploaded or remote code.",
       question="Can an attacker control the include path?"),
    _r("php-unserialize", "state-inconsistency", "high", ("PHP",),
       r"\bunserialize\s*\(",
       rationale="Unserializing untrusted data can instantiate arbitrary objects.",
       question="Can an attacker supply the serialized data?"),
    _r("php-sql-injection", "state-inconsistency", "high", ("PHP",),
       r"(?:mysql_query|mysqli_query)\s*\([^)]*\$",
       rationale="Concatenating input into SQL is injection.",
       question="Can an attacker control the query?"),
    _r("php-weak-hash", "info-disclosure", "medium", ("PHP",),
       r"\b(?:md5|sha1)\s*\(",
       rationale="MD5/SHA-1 are broken for security use.",
       question="Is the hash used for a security property?"),
    _r("php-upload", "access-control", "medium", ("PHP",),
       r"\bmove_uploaded_file\b",
       rationale="An upload moved without validating type and name can become executable.",
       question="Can an attacker control the filename or content type?"),
    _r("php-assert", "state-inconsistency", "low", ("PHP",),
       r"\bassert\s*\(",
       rationale="assert with a string evaluates it as code in older configurations.",
       question="Can an attacker control the asserted expression?"),
    _r("php-hardcoded-secret", "info-disclosure", "medium", ("PHP",),
       r"(?:api_key|secret|token|password)\s*=\s*['\"][A-Za-z0-9_\-]{16,}['\"]",
       rationale="A secret in source is exposed to anyone with the repository.",
       question="Is the secret live, and can it be rotated?"),
)

# ---------------------------------------------------------------------------
# Ruby
# ---------------------------------------------------------------------------

_RUBY: tuple[ScanRule, ...] = (
    _r("rb-eval", "state-inconsistency", "high", ("Ruby",),
       r"\beval\s*\(|instance_eval|class_eval",
       rationale="eval executes attacker-influenced text as code.",
       question="Can an attacker control the evaluated string?"),
    _r("rb-system", "state-inconsistency", "high", ("Ruby",),
       r"\b(?:system|exec|spawn)\s*\(|%x\{",
       rationale="A shell command with attacker-influenced text is command injection.",
       question="Can an attacker control any part of the command?"),
    _r("rb-yaml-load", "state-inconsistency", "high", ("Ruby",),
       r"YAML\.load\s*\(",
       guard=r"safe_load|permitted_classes",
       rationale="YAML.load can instantiate arbitrary objects.",
       question="Can an attacker supply the YAML, and is the load safe?"),
    _r("rb-marshal", "state-inconsistency", "high", ("Ruby",),
       r"Marshal\.load",
       rationale="Marshal.load of untrusted data can execute arbitrary code.",
       question="Can an attacker supply the marshalled data?"),
    _r("rb-send", "state-inconsistency", "medium", ("Ruby",),
       r"\.send\s*\(|\bconstantize\b",
       rationale="Calling a method or class chosen by input reaches unexpected code.",
       question="Can an attacker control the method or class name?"),
    _r("rb-sql-injection", "state-inconsistency", "high", ("Ruby",),
       r"where\s*\(\s*\"|find_by_sql\s*\(",
       rationale="Concatenating input into SQL is injection.",
       question="Can an attacker control the query?"),
    _r("rb-open-url", "access-control", "high", ("Ruby",),
       r"open\s*\(\s*(?:params|url)",
       rationale="Opening an attacker-chosen URL can reach internal services or a file.",
       question="Can an attacker choose the URL or scheme?"),
    _r("rb-hardcoded-secret", "info-disclosure", "medium", ("Ruby",),
       r"(?:api_key|secret|token|password)\s*=\s*['\"][A-Za-z0-9_\-]{16,}['\"]",
       rationale="A secret in source is exposed to anyone with the repository.",
       question="Is the secret live, and can it be rotated?"),
)

# ---------------------------------------------------------------------------
# C#
# ---------------------------------------------------------------------------

_CSHARP: tuple[ScanRule, ...] = (
    _r("cs-process", "state-inconsistency", "high", ("C#",),
       r"Process\.Start\s*\(",
       rationale="A process with attacker-influenced arguments is command injection.",
       question="Can an attacker control any argument to the process?"),
    _r("cs-binary-formatter", "state-inconsistency", "high", ("C#",),
       r"BinaryFormatter",
       rationale="BinaryFormatter of untrusted data can execute arbitrary code.",
       question="Can an attacker supply the serialized data?"),
    _r("cs-sql-injection", "state-inconsistency", "high", ("C#",),
       r"new\s+SqlCommand\s*\([^)]*\+|ExecuteReader\s*\(\s*[^)]*\+",
       rationale="Concatenating input into SQL is injection.",
       question="Can an attacker control the query?"),
    _r("cs-weak-hash", "info-disclosure", "medium", ("C#",),
       r"(?:MD5|SHA1)\.Create\s*\(",
       rationale="MD5/SHA-1 are broken for security use.",
       question="Is the hash used for a security property?"),
    _r("cs-random", "info-disclosure", "medium", ("C#",),
       r"new\s+Random\s*\(",
       rationale="System.Random is not cryptographically secure.",
       question="Is the random value used for a security decision?"),
    _r("cs-assembly-load", "state-inconsistency", "medium", ("C#",),
       r"Assembly\.Load|Type\.GetType\s*\(",
       rationale="Loading an attacker-chosen type or assembly reaches unexpected code.",
       question="Can an attacker control the type or assembly name?"),
    _r("cs-hardcoded-secret", "info-disclosure", "medium", ("C#",),
       r"(?:ApiKey|Secret|Token|Password)\s*=\s*\"[A-Za-z0-9_\-]{16,}\"",
       rationale="A secret in source is exposed to anyone with the repository.",
       question="Is the secret live, and can it be rotated?"),
)

# ---------------------------------------------------------------------------
# Go
# ---------------------------------------------------------------------------

_GO: tuple[ScanRule, ...] = (
    _r("go-exec", "state-inconsistency", "high", ("Go",),
       r"exec\.Command\s*\(",
       rationale="A process with attacker-influenced arguments is command injection.",
       question="Can an attacker control any argument to the command?"),
    _r("go-weak-hash", "info-disclosure", "medium", ("Go",),
       r"crypto/(?:md5|sha1)",
       rationale="MD5/SHA-1 are broken for security use.",
       question="Is the hash used for a security property?"),
    _r("go-math-rand", "info-disclosure", "medium", ("Go",),
       r"math/rand",
       rationale="math/rand is not cryptographically secure.",
       question="Is the random value used for a security decision?"),
    _r("go-tls-insecure", "info-disclosure", "high", ("Go",),
       r"InsecureSkipVerify\s*:\s*true",
       rationale="Disabling certificate verification enables a man-in-the-middle.",
       question="Can an attacker position themselves between the client and the server?"),
    _r("go-sql-sprintf", "state-inconsistency", "high", ("Go",),
       r"fmt\.Sprintf\s*\(\s*\".*(?:SELECT|INSERT|UPDATE|DELETE)",
       rationale="Building SQL with Sprintf is injection.",
       question="Can an attacker control any formatted value?"),
    _r("go-unsafe", "state-inconsistency", "medium", ("Go",),
       r"unsafe\.Pointer",
       rationale="unsafe bypasses the type system and can turn a bug into memory corruption.",
       question="Can an attacker influence the memory the pointer reaches?"),
    _r("go-hardcoded-secret", "info-disclosure", "medium", ("Go",),
       r"(?:apiKey|secret|token|password)\s*:?=\s*\"[A-Za-z0-9_\-]{16,}\"",
       rationale="A secret in source is exposed to anyone with the repository.",
       question="Is the secret live, and can it be rotated?"),
)

# ---------------------------------------------------------------------------
# Rust / Substrate
# ---------------------------------------------------------------------------

_RUST: tuple[ScanRule, ...] = (
    _r("rs-unsafe", "state-inconsistency", "medium", ("Rust/Substrate",),
       r"\bunsafe\s*\{",
       rationale="unsafe bypasses Rust's guarantees and can turn a bug into memory corruption.",
       question="Can an attacker influence the unsafe block's inputs?"),
    _r("rs-transmute", "state-inconsistency", "high", ("Rust/Substrate",),
       r"\btransmute\b",
       rationale="transmute reinterprets bits and can break invariants.",
       question="Can an attacker influence the value being transmuted?"),
    _r("rs-command", "state-inconsistency", "high", ("Rust/Substrate",),
       r"Command::new\s*\(",
       rationale="A process with attacker-influenced arguments is command injection.",
       question="Can an attacker control any argument to the command?"),
    _r("rs-weak-hash", "info-disclosure", "medium", ("Rust/Substrate",),
       r"\b(?:md5|sha1)\b",
       rationale="MD5/SHA-1 are broken for security use.",
       question="Is the hash used for a security property?"),
    _r("rs-unwrap", "denial-of-service", "low", ("Rust/Substrate",),
       r"\.unwrap\s*\(\)|\.expect\s*\(",
       rationale="unwrap/expect panics on the error path.",
       question="Can an attacker make it fail on a path other users depend on?"),
    _r("rs-hardcoded-secret", "info-disclosure", "medium", ("Rust/Substrate",),
       r"(?:api_key|secret|token|password)\s*[:=]\s*\"[A-Za-z0-9_\-]{16,}\"",
       rationale="A secret in source is exposed to anyone with the repository.",
       question="Is the secret live, and can it be rotated?"),
)

# ---------------------------------------------------------------------------
# TON FunC / Tact
# ---------------------------------------------------------------------------

_TON: tuple[ScanRule, ...] = (
    _r("func-recv-internal", "access-control", "medium", ("TON FunC/Tact",),
       r"recv_internal",
       rationale="recv_internal is the attacker-reachable message handler.",
       question="What can an arbitrary sender do through recv_internal?"),
    _r("func-send", "silent-transfer-failure", "low", ("TON FunC/Tact",),
       r"send_raw_message",
       rationale="send_raw_message's mode and flags decide whether a failure is silent.",
       question="Can the recipient make the send fail silently, and is the mode safe?"),
    _r("func-load-data", "state-inconsistency", "low", ("TON FunC/Tact",),
       r"load_data|get_data",
       rationale="Contract data is the state an attacker wants to steer.",
       question="Can an unprivileged sender reach this data write?"),
    _r("tact-receive", "access-control", "medium", ("TON FunC/Tact",),
       r"\breceive\s*\(",
       rationale="A Tact receiver is the attacker-reachable message handler.",
       question="What can an arbitrary sender do through this receiver?"),
    _r("tact-send", "silent-transfer-failure", "low", ("TON FunC/Tact",),
       r"\bsend\s*\(",
       rationale="A send's mode and flags decide whether a failure is silent.",
       question="Can the recipient make the send fail silently?"),
    _r("tact-owner", "access-control", "medium", ("TON FunC/Tact",),
       r"\bself\.owner\b",
       rationale="An owner check must be explicit before a privileged action.",
       question="Is self.owner checked against the sender before the privileged action?"),
)

# ---------------------------------------------------------------------------
# Kotlin
# ---------------------------------------------------------------------------

_KOTLIN: tuple[ScanRule, ...] = (
    _r("kt-runtime-exec", "state-inconsistency", "high", ("Kotlin",),
       r"Runtime\.getRuntime\(\)\.exec\s*\(|ProcessBuilder\s*\(",
       rationale="A process with attacker-influenced arguments is command injection.",
       question="Can an attacker control any argument to the process?"),
    _r("kt-deserialization", "state-inconsistency", "high", ("Kotlin",),
       r"ObjectInputStream|\.readObject\s*\(",
       rationale="Java deserialization of untrusted data can execute arbitrary code.",
       question="Can an attacker supply the serialized data?"),
    _r("kt-weak-hash", "info-disclosure", "medium", ("Kotlin",),
       r"MessageDigest\.getInstance\s*\(\s*\"(?:MD5|SHA-1)\"",
       rationale="MD5/SHA-1 are broken for security use.",
       question="Is the hash used for a security property?"),
    _r("kt-random", "info-disclosure", "medium", ("Kotlin",),
       r"new\s+Random\s*\(|Math\.random\s*\(",
       rationale="java.util.Random is not cryptographically secure.",
       question="Is the random value used for a security decision?"),
    _r("kt-class-for-name", "state-inconsistency", "medium", ("Kotlin",),
       r"Class\.forName\s*\(",
       rationale="Loading an attacker-chosen class name can reach unexpected code.",
       question="Can an attacker control the class name?"),
    _r("kt-hardcoded-secret", "info-disclosure", "medium", ("Kotlin",),
       r"(?:apiKey|secret|token|password)\s*=\s*\"[A-Za-z0-9_\-]{16,}\"",
       rationale="A secret in source is exposed to anyone with the repository.",
       question="Is the secret live, and can it be rotated?"),
)

# ---------------------------------------------------------------------------
# Swift
# ---------------------------------------------------------------------------

_SWIFT: tuple[ScanRule, ...] = (
    _r("sw-process", "state-inconsistency", "high", ("Swift",),
       r"\bProcess\s*\(|\bNSTask\s*\(",
       rationale="A process with attacker-influenced arguments is command injection.",
       question="Can an attacker control any argument to the process?"),
    _r("sw-force-unwrap", "denial-of-service", "low", ("Swift",),
       r"\btry!\s|\bas!\s",
       rationale="A forced unwrap/cast traps on the error path.",
       question="Can an attacker make the unwrap fail on a path other users depend on?"),
    _r("sw-weak-hash", "info-disclosure", "medium", ("Swift",),
       r"\bInsecure\.MD5\b|\bCC_MD5\b|\bMD5\s*\(",
       rationale="MD5 is broken for security use.",
       question="Is the hash used for a security property?"),
    _r("sw-arc4random", "info-disclosure", "medium", ("Swift",),
       r"\barc4random\s*\(",
       rationale="arc4random is not suitable for cryptographic secrets.",
       question="Is the random value used for a security decision?"),
    _r("sw-http", "info-disclosure", "low", ("Swift",),
       r"http://",
       rationale="Plain HTTP exposes the request and its credentials.",
       question="Can an attacker observe or modify the request?"),
    _r("sw-hardcoded-secret", "info-disclosure", "medium", ("Swift",),
       r"(?:apiKey|secret|token|password)\s*=\s*\"[A-Za-z0-9_\-]{16,}\"",
       rationale="A secret in source is exposed to anyone with the repository.",
       question="Is the secret live, and can it be rotated?"),
)

# ---------------------------------------------------------------------------
# Scala
# ---------------------------------------------------------------------------

_SCALA: tuple[ScanRule, ...] = (
    _r("sc-runtime-exec", "state-inconsistency", "high", ("Scala",),
       r"Runtime\.getRuntime\(\)\.exec\s*\(|ProcessBuilder\s*\(",
       rationale="A process with attacker-influenced arguments is command injection.",
       question="Can an attacker control any argument to the process?"),
    _r("sc-deserialization", "state-inconsistency", "high", ("Scala",),
       r"ObjectInputStream|\.readObject\s*\(",
       rationale="Java deserialization of untrusted data can execute arbitrary code.",
       question="Can an attacker supply the serialized data?"),
    _r("sc-weak-hash", "info-disclosure", "medium", ("Scala",),
       r"MessageDigest\.getInstance\s*\(\s*\"(?:MD5|SHA-1)\"",
       rationale="MD5/SHA-1 are broken for security use.",
       question="Is the hash used for a security property?"),
    _r("sc-random", "info-disclosure", "medium", ("Scala",),
       r"new\s+Random\s*\(|Math\.random\s*\(",
       rationale="java.util.Random is not cryptographically secure.",
       question="Is the random value used for a security decision?"),
    _r("sc-class-for-name", "state-inconsistency", "medium", ("Scala",),
       r"Class\.forName\s*\(",
       rationale="Loading an attacker-chosen class name can reach unexpected code.",
       question="Can an attacker control the class name?"),
    _r("sc-hardcoded-secret", "info-disclosure", "medium", ("Scala",),
       r"(?:apiKey|secret|token|password)\s*=\s*\"[A-Za-z0-9_\-]{16,}\"",
       rationale="A secret in source is exposed to anyone with the repository.",
       question="Is the secret live, and can it be rotated?"),
)

# ---------------------------------------------------------------------------
# Dart
# ---------------------------------------------------------------------------

_DART: tuple[ScanRule, ...] = (
    _r("dart-process", "state-inconsistency", "high", ("Dart",),
       r"Process\.(?:run|start)\s*\(",
       rationale="A process with attacker-influenced arguments is command injection.",
       question="Can an attacker control any argument to the process?"),
    _r("dart-random", "info-disclosure", "medium", ("Dart",),
       r"\bRandom\s*\(",
       rationale="dart:math Random is not cryptographically secure.",
       question="Is the random value used for a security decision?"),
    _r("dart-weak-hash", "info-disclosure", "medium", ("Dart",),
       r"\bmd5\b|\bsha1\b",
       rationale="MD5/SHA-1 are broken for security use.",
       question="Is the hash used for a security property?"),
    _r("dart-http", "info-disclosure", "low", ("Dart",),
       r"http://",
       rationale="Plain HTTP exposes the request and its credentials.",
       question="Can an attacker observe or modify the request?"),
    _r("dart-hardcoded-secret", "info-disclosure", "medium", ("Dart",),
       r"(?:apiKey|secret|token|password)\s*=\s*['\"][A-Za-z0-9_\-]{16,}['\"]",
       rationale="A secret in source is exposed to anyone with the repository.",
       question="Is the secret live, and can it be rotated?"),
)

# ---------------------------------------------------------------------------
# Elixir
# ---------------------------------------------------------------------------

_ELIXIR: tuple[ScanRule, ...] = (
    _r("ex-eval", "state-inconsistency", "high", ("Elixir",),
       r"Code\.eval_string|Code\.eval_file",
       rationale="Evaluating attacker-influenced text as code is remote code execution.",
       question="Can an attacker control any part of the evaluated string?"),
    _r("ex-system", "state-inconsistency", "high", ("Elixir",),
       r"System\.cmd\s*\(|:os\.cmd",
       rationale="A shell command with attacker-influenced text is command injection.",
       question="Can an attacker control any part of the command?"),
    _r("ex-atom", "denial-of-service", "medium", ("Elixir",),
       r"String\.to_atom\s*\(",
       rationale="Converting attacker input to an atom can exhaust the atom table.",
       question="Can an attacker send many distinct values?"),
    _r("ex-hardcoded-secret", "info-disclosure", "medium", ("Elixir",),
       r"(?:api_key|secret|token|password)\s*[:=]\s*\"[A-Za-z0-9_\-]{16,}\"",
       rationale="A secret in source is exposed to anyone with the repository.",
       question="Is the secret live, and can it be rotated?"),
)

# ---------------------------------------------------------------------------
# Perl
# ---------------------------------------------------------------------------

_PERL: tuple[ScanRule, ...] = (
    _r("pl-eval", "state-inconsistency", "high", ("Perl",),
       r"\beval\s*[\('\"{]",
       rationale="eval executes attacker-influenced text as code.",
       question="Can an attacker control the evaluated string?"),
    _r("pl-system", "state-inconsistency", "high", ("Perl",),
       r"\bsystem\s*\(|\bqx\b|`[^`]+`",
       rationale="A shell command with attacker-influenced text is command injection.",
       question="Can an attacker control any part of the command?"),
    _r("pl-open", "access-control", "medium", ("Perl",),
       r"\bopen\s*\(\s*\$",
       rationale="Opening an attacker-chosen path can read or write arbitrary files.",
       question="Can an attacker control the path?"),
    _r("pl-weak-hash", "info-disclosure", "medium", ("Perl",),
       r"\b(?:md5|sha1)\b",
       rationale="MD5/SHA-1 are broken for security use.",
       question="Is the hash used for a security property?"),
    _r("pl-hardcoded-secret", "info-disclosure", "medium", ("Perl",),
       r"(?:api_key|secret|token|password)\s*=\s*['\"][A-Za-z0-9_\-]{16,}['\"]",
       rationale="A secret in source is exposed to anyone with the repository.",
       question="Is the secret live, and can it be rotated?"),
)

# ---------------------------------------------------------------------------
# Lua
# ---------------------------------------------------------------------------

_LUA: tuple[ScanRule, ...] = (
    _r("lua-load", "state-inconsistency", "high", ("Lua",),
       r"\bloadstring\b|\bload\s*\(|\bdofile\s*\(",
       rationale="Loading attacker-influenced text as code is remote code execution.",
       question="Can an attacker control the loaded string or file?"),
    _r("lua-execute", "state-inconsistency", "high", ("Lua",),
       r"os\.execute\s*\(|io\.popen\s*\(",
       rationale="A shell command with attacker-influenced text is command injection.",
       question="Can an attacker control any part of the command?"),
    _r("lua-hardcoded-secret", "info-disclosure", "medium", ("Lua",),
       r"(?:api_key|secret|token|password)\s*=\s*['\"][A-Za-z0-9_\-]{16,}['\"]",
       rationale="A secret in source is exposed to anyone with the repository.",
       question="Is the secret live, and can it be rotated?"),
)

# ---------------------------------------------------------------------------
# Zig
# ---------------------------------------------------------------------------

_ZIG: tuple[ScanRule, ...] = (
    _r("zig-ptr-cast", "state-inconsistency", "medium", ("Zig",),
       r"@ptrCast\s*\(|@intToPtr\s*\(",
       rationale="An unchecked pointer cast can turn a bug into memory corruption.",
       question="Can an attacker influence the value being cast?"),
    _r("zig-child-process", "state-inconsistency", "high", ("Zig",),
       r"std\.ChildProcess",
       rationale="A process with attacker-influenced arguments is command injection.",
       question="Can an attacker control any argument to the process?"),
    _r("zig-hardcoded-secret", "info-disclosure", "medium", ("Zig",),
       r"(?:api_key|secret|token|password)\s*=\s*\"[A-Za-z0-9_\-]{16,}\"",
       rationale="A secret in source is exposed to anyone with the repository.",
       question="Is the secret live, and can it be rotated?"),
)

# ---------------------------------------------------------------------------
# Objective-C
# ---------------------------------------------------------------------------

_OBJC: tuple[ScanRule, ...] = (
    _r("objc-msg-send", "state-inconsistency", "medium", ("Objective-C",),
       r"objc_msgSend\s*\(",
       rationale="A raw message send bypasses the typed interface and its checks.",
       question="Can an attacker influence the selector or arguments?"),
    _r("objc-system", "state-inconsistency", "high", ("Objective-C",),
       r"\bsystem\s*\(|\bNSTask\b",
       rationale="A shell command with attacker-influenced text is command injection.",
       question="Can an attacker control any part of the command?"),
    _r("objc-strcpy", "state-inconsistency", "high", ("Objective-C",),
       r"\bstrcpy\s*\(|\bstrcat\s*\(|\bsprintf\s*\(",
       rationale="An unbounded C string function overflows the destination.",
       question="Can an attacker control the source length?"),
    _r("objc-weak-hash", "info-disclosure", "medium", ("Objective-C",),
       r"\bCC_MD5\b|\bCC_SHA1\b",
       rationale="MD5/SHA-1 are broken for security use.",
       question="Is the hash used for a security property?"),
    _r("objc-hardcoded-secret", "info-disclosure", "medium", ("Objective-C",),
       r"(?:apiKey|secret|token|password)\s*=\s*@\"[A-Za-z0-9_\-]{16,}\"",
       rationale="A secret in source is exposed to anyone with the repository.",
       question="Is the secret live, and can it be rotated?"),
)

# ---------------------------------------------------------------------------
# Generic (every file)
# ---------------------------------------------------------------------------

_GENERIC: tuple[ScanRule, ...] = (
    _r("secret-aws-access-key", "info-disclosure", "high", (GENERIC,),
       r"AKIA[0-9A-Z]{16}",
       rationale="An AWS access key id in source is exposed to anyone with the repository.",
       question="Is the key live, and can it be rotated?"),
    _r("secret-private-key", "info-disclosure", "high", (GENERIC,),
       r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
       rationale="A private key in source is compromised.",
       question="Is the key live, and can it be rotated?"),
    _r("secret-github-token", "info-disclosure", "high", (GENERIC,),
       r"gh[pousr]_[A-Za-z0-9]{36}",
       rationale="A GitHub token in source is exposed to anyone with the repository.",
       question="Is the token live, and can it be revoked?"),
    _r("secret-slack-token", "info-disclosure", "high", (GENERIC,),
       r"xox[baprs]-[A-Za-z0-9-]{10,}",
       rationale="A Slack token in source is exposed to anyone with the repository.",
       question="Is the token live, and can it be revoked?"),
    _r("secret-google-api-key", "info-disclosure", "medium", (GENERIC,),
       r"AIza[0-9A-Za-z_\-]{35}",
       rationale="A Google API key in source is exposed to anyone with the repository.",
       question="Is the key live, restricted, and can it be rotated?"),
    _r("secret-stripe-live-key", "info-disclosure", "high", (GENERIC,),
       r"sk_live_[0-9a-zA-Z]{24,}",
       rationale="A Stripe live key in source is exposed to anyone with the repository.",
       question="Is the key live, and can it be rotated?"),
    _r("secret-jwt", "info-disclosure", "medium", (GENERIC,),
       r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.",
       rationale="A JWT in source may still be valid and grants its claims.",
       question="Is the token live, and what does it authorize?"),
    _r("secret-in-url", "info-disclosure", "medium", (GENERIC,),
       r"://[^/\s:@]+:[^/\s:@]+@",
       rationale="A credential embedded in a URL is exposed in logs and source.",
       question="Is the credential live, and can it be rotated?"),
    _r("debug-flag", "info-disclosure", "low", (GENERIC,),
       r"(?:DEBUG|debug)\s*[:=]\s*(?:true|True|1)",
       rationale="A debug flag left on can expose internals in production.",
       question="Is debug mode reachable in production?"),
)


# ---------------------------------------------------------------------------
# Shell / SQL / Protobuf: a tree's deployment scripts, database queries and
# message schemas, opened by the same scan (and the same static triage) as its
# code, so the languages a deployment actually runs are read, not skipped.
# ---------------------------------------------------------------------------

_SHELL: tuple[ScanRule, ...] = (
    _r("sh-curl-pipe-shell", "privilege-escalation", "high", ("Shell",),
       r"(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|da|z)?sh\b",
       rationale="Piping a downloaded script into a shell runs whatever the "
                 "server sends today, with no review between fetch and execute.",
       question="Can the fetched content change after it was reviewed?"),
    _r("sh-eval", "privilege-escalation", "medium", ("Shell",),
       r"(?<![\w.])eval\s+[\"$`]",
       rationale="eval of a value from input or the environment executes "
                 "attacker-controlled code in the caller's context.",
       question="Is the eval argument ever influenced by an untrusted source?"),
    _r("sh-chmod-world", "privilege-escalation", "medium", ("Shell",),
       r"\bchmod\s+(?:-\w+\s+)*0?777\b",
       rationale="A world-writable file lets any local user replace its "
                 "contents and run code as the service that executes it.",
       question="Could a less-privileged local user rewrite this path?"),
    _r("sh-hardcoded-secret", "info-disclosure", "medium", ("Shell",),
       r"(?i)\b(?:api[_-]?key|password|passwd|secret|token)\s*=\s*[\"'][^\"'$]{6,}[\"']",
       rationale="A literal credential in a script is committed and leaks "
                 "wherever the script is copied or logged.",
       question="Is this a live credential (rotate it) or a placeholder?"),
)

_SQL: tuple[ScanRule, ...] = (
    _r("sql-grant-all", "privilege-escalation", "high", ("SQL",),
       r"(?i)\bGRANT\s+ALL\b[^;]*\bTO\b",
       rationale="GRANT ALL hands a role every privilege on every object, far "
                 "beyond the least privilege the role needs.",
       question="Does this role need every privilege on every object?"),
    _r("sql-drop", "denial-of-service", "medium", ("SQL",),
       r"(?i)\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b",
       rationale="A DROP in a migration or script destroys data with no undo "
                 "if it runs against the wrong database.",
       question="Is this DROP guarded by a backup or an existence check?"),
    _r("sql-unbounded-write", "state-inconsistency", "medium", ("SQL",),
       r"(?i)\b(?:UPDATE|DELETE)\s+(?:FROM\s+)?\w+[^;]*;",
       guard=r"(?i)\bWHERE\b|\bLIMIT\b",
       rationale="An UPDATE/DELETE with no WHERE rewrites or erases every row "
                 "in the table; the guard suppresses the intended full-table write.",
       question="Is the missing WHERE a deliberate full-table write?"),
)

_PROTOBUF: tuple[ScanRule, ...] = (
    _r("proto-float-amount", "rounding-precision", "medium", ("Protobuf",),
       r"(?m)^\s*(?:float|double)\s+\w+\s*=\s*\d+\s*;",
       guard=r"(?i)(lat|lon|latitude|longitude|ratio|weight|score|percent|rate)",
       rationale="A float/double cannot represent money or balances exactly; a "
                 "wire amount must be an integer minor unit.",
       question="Does this field carry a quantity that must be exact?"),
    _r("proto-any-field", "state-inconsistency", "low", ("Protobuf",),
       r"\bgoogle\.protobuf\.Any\b",
       rationale="An Any field is an untyped payload: the consumer cannot tell "
                 "which message it holds without an explicit allow-list.",
       question="Is the Any type restricted to a known set before it is acted on?"),
)

#: The rule packs by canonical language name. ``Generic`` runs on every file.
RULES: dict[str, tuple[ScanRule, ...]] = {
    "Solidity": _SOLIDITY,
    "Shell": _SHELL,
    "SQL": _SQL,
    "Protobuf": _PROTOBUF,
    "Vyper": _VYPER,
    "Move": _MOVE,
    "Cairo": _CAIRO,
    "JavaScript/TypeScript": _JS,
    "Python": _PYTHON,
    "C/C++": _CPP,
    "Java": _JAVA,
    "PHP": _PHP,
    "Ruby": _RUBY,
    "C#": _CSHARP,
    "Go": _GO,
    "Rust/Substrate": _RUST,
    "TON FunC/Tact": _TON,
    "Kotlin": _KOTLIN,
    "Swift": _SWIFT,
    "Scala": _SCALA,
    "Dart": _DART,
    "Elixir": _ELIXIR,
    "Perl": _PERL,
    "Lua": _LUA,
    "Zig": _ZIG,
    "Objective-C": _OBJC,
    GENERIC: _GENERIC,
}

#: Languages with an in-engine rule pack (the Generic pack is not a language).
#: The infrastructure packs share this registry, this taxonomy and this triage:
#: a tree's deployment surface is opened by the same scan that opens its code.
from .infra import INFRA_RULES  # noqa: E402  (import after ScanRule is defined)

RULES.update(INFRA_RULES)

# Web-application packs are *appended* to the existing language packs (never
# replacing them), so a web tree is opened for the XSS / XXE / CRLF / CORS /
# JWT / prototype-pollution classes a web bounty pays for, on top of the
# per-language shapes already present.
from .web_packs import WEB_RULES  # noqa: E402  (import after ScanRule is defined)

for _web_lang, _web_rules in WEB_RULES.items():
    RULES[_web_lang] = RULES.get(_web_lang, ()) + _web_rules

# The wider web-application classes (injection, deserialisation, SSRF, the
# template engines) are appended the same way, so a web tree is opened for the
# bugs a web program pays for and never for one the packs do not name.
from .web_app_packs import EXTRA_WEB_RULES  # noqa: E402

for _web_lang, _web_rules in EXTRA_WEB_RULES.items():
    RULES[_web_lang] = RULES.get(_web_lang, ()) + _web_rules

from .defi_packs import SOLIDITY_RULES  # noqa: E402

RULES["Solidity"] = RULES.get("Solidity", ()) + SOLIDITY_RULES

#: The languages with a pack come from the one registry
#: (:mod:`blackheart.languages`), which also states each language's tier; the
#: registry is validated *against these keys* right here, so a pack without a
#: registry entry (or an entry without a pack) cannot be imported at all.
SUPPORTED_LANGUAGES: tuple[str, ...] = tuple(
    sorted(name for name in RULES if name != GENERIC)
)

from ..languages import validate as _validate_languages  # noqa: E402

_validate_languages(packs=SUPPORTED_LANGUAGES)


def rules_for(language: str) -> tuple[ScanRule, ...]:
    """The language pack plus the generic pack, or just the generic pack."""
    if language == GENERIC:
        return RULES[GENERIC]
    return RULES.get(language, ()) + RULES[GENERIC]


def all_rules() -> tuple[ScanRule, ...]:
    return tuple(rule for pack in RULES.values() for rule in pack)
