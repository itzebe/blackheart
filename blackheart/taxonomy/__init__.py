"""The bug-class ledger: every attack type BLACKHEART claims to pursue, and
what it can actually do about each one.

The objective catalogue answers *what an attacker wants* (30 categories). The
invariant registry answers *what the engine can execute*. The rule packs answer
*what the scanner can flag*. None of them answers the question an operator
actually asks before trusting a verdict: **of every known bug type, which ones
does this system open, which does it only flag, and which does it not look at at
all?**

That is the deepest way a hunter misses a bug -- not a weak search, but a class
the system never opened and never said it skipped. A bounded negative is
honest only when the denominator travels with it. This module is the
denominator for the *bug-type* axis, in one table, so an omission cannot be
silent:

``MODELLED``
    an executable vulnerable/guarded pair exists (or a derived model) and the
    certifier can break the class on real code. Resolved against
    :data:`blackheart.invariants.registry.TARGET_SPECS` and the derived-model
    families -- never asserted by hand.
``LEAD``
    a rule (or a manipulation primitive) produces a statically triaged lead.
    A lead is never a finding.
``NAMED_GAP``
    the class is not opened. It carries a reason and the next action that would
    open it, and it is counted as a gap -- never quietly dropped.

A model is a **representative** of its class, not exhaustive coverage: one
vulnerable/guarded pair proves the engine can break the class, not that every
instance of it is caught. The ledger says so rather than implying a guarantee.

``blackheart taxonomy`` renders it; :func:`validate` refuses an inconsistent
ledger (a ``MODELLED`` row naming a model that does not exist, a ``LEAD`` row
naming a rule that does not exist, a ``NAMED_GAP`` with no next action) so the
table cannot drift from the code it describes.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

MODELLED = "MODELLED"
LEAD = "LEAD"
NAMED_GAP = "NAMED_GAP"
#: A class this engine must never claim: it needs a trusted party to be the
#: adversary (a colluding majority, a builder market, a ceremony) or an off-chain
#: condition the code does not control (a stolen key, a phishing page, a hijacked
#: DNS), which is what the unprivileged-attacker model excludes. The row is
#: explicit, with the reason and where the finding belongs, so it is never
#: silently absent. Two families live here: the trusted-party classes the master
#: list names (a colluding majority, a builder market), and the classes a live
#: incident corpus names most but no state machine expresses (custody, phishing,
#: supply chain) -- both counted, neither claimed.
OUT_OF_SCOPE = "OUT_OF_SCOPE"
STATUSES: tuple[str, ...] = (MODELLED, LEAD, NAMED_GAP, OUT_OF_SCOPE)

#: Where an out-of-scope class belongs instead of this engine.
OUT_OF_SCOPE_KINDS: tuple[str, ...] = (
    "centralization", "market-structure", "social-engineering",
    "ceremony-provenance", "infrastructure",
)

#: Sections of the master bug list, A-I. Every section must hold at least one row.
SECTIONS: dict[str, str] = {
    "A": "Core EVM",
    "B": "Access / auth",
    "C": "Signatures / crypto",
    "D": "DeFi money bugs",
    "E": "Bridge / cross-chain",
    "F": "Governance / token",
    "G": "Solana specific",
    "H": "2025-2026 new",
    "I": "Web / off-chain",
}

#: Derived-model families a ``MODELLED`` row may name instead of a registry
#: target: a model built from source by ``ingest`` and searched by the same
#: certifier, so it is executable but is not a hand-authored registry pair.
DERIVED_MODELS: dict[str, str] = {
    "anchor-target": "blackheart.ingest.anchor_target",
    "pallet-target": "blackheart.ingest.rust_synth",
    "solana-target": "blackheart.ingest.anchor_target",
    "js-ts-model": "blackheart.ingest.js_ts_synth",
    "py-model": "blackheart.ingest.py_synth",
    "vyper-model": "blackheart.ingest.vyper_synth",
    "solidity-composition": "blackheart.ingest.protocol",
}

VERIFIED_AT = "2026-12-21"


@dataclass(frozen=True)
class BugClass:
    """One attack type, and the strongest thing BLACKHEART can do about it."""

    key: str
    section: str
    title: str
    status: str
    #: Objective category the class maps to (``MODELLED`` rows).
    category: str = ""
    #: Registry target name or derived-model family (``MODELLED`` rows).
    model: str = ""
    #: Scan rule, ingest rule, ``primitive:<id>`` or a check id (``LEAD`` rows).
    lead: str = ""
    #: Why the class is not opened (``NAMED_GAP`` rows).
    reason: str = ""
    #: The single action that would open it (``NAMED_GAP`` rows).
    next_action: str = ""
    #: An honest limitation on a ``MODELLED`` or ``LEAD`` row.
    note: str = ""
    #: Why the class needs a trusted-party adversary (``OUT_OF_SCOPE`` rows).
    belongs_to: str = ""

    def to_dict(self) -> dict:
        out = {"key": self.key, "section": self.section, "title": self.title,
               "status": self.status}
        for name in ("category", "model", "lead", "reason", "next_action", "note",
                     "belongs_to"):
            value = getattr(self, name)
            if value:
                out[name] = value
        return out


def _m(key: str, section: str, title: str, model: str, category: str,
       note: str = "") -> BugClass:
    return BugClass(key, section, title, MODELLED, category=category,
                    model=model, note=note)


def _l(key: str, section: str, title: str, lead: str, note: str = "") -> BugClass:
    return BugClass(key, section, title, LEAD, lead=lead, note=note)


def _g(key: str, section: str, title: str, reason: str,
       next_action: str, note: str = "") -> BugClass:
    return BugClass(key, section, title, NAMED_GAP, reason=reason,
                    next_action=next_action, note=note)


def _x(key: str, section: str, title: str, reason: str, belongs_to: str,
       note: str = "") -> BugClass:
    return BugClass(key, section, title, OUT_OF_SCOPE, reason=reason,
                    belongs_to=belongs_to, note=note)


# --------------------------------------------------------------------------- #
# The table
# --------------------------------------------------------------------------- #

_TABLE: tuple[BugClass, ...] = (
    # -- A. Core EVM -------------------------------------------------------- #
    _m("evm.reentrancy.classic", "A", "Reentrancy (classic)", "callback-reentrancy",
       "callback-reentrancy"),
    _m("evm.reentrancy.read-only", "A", "Read-only reentrancy (view function)",
       "readonly-reentrancy", "callback-reentrancy",
       note="a view read mid-callback returns an inconsistent price"),
    _m("evm.reentrancy.cross-function", "A", "Cross-function reentrancy",
       "cross-function-reentrancy", "callback-reentrancy"),
    _m("evm.reentrancy.cross-contract", "A", "Cross-contract reentrancy",
       "callback-reentrancy", "callback-reentrancy",
       note="modelled single-contract; the cross-contract form is composed by "
            "ingest/protocol, which executes the callee's own operations at the "
            "call point"),
    _m("evm.reentrancy.token-callback", "A", "ERC777 / ERC721 / ERC1155 callback",
       "erc721-callback-reentrancy", "callback-reentrancy",
       note="ERC721 safeTransferFrom and the ERC1155 batch redeem are modelled; "
            "ERC777 is the same callback-before-effects shape, not separately named"),
    _m("evm.integer.overflow", "A", "Integer overflow", "unchecked-mul-overflow",
       "accounting-manipulation",
       note="plus the overflow:no-wrap invariant on pre-0.8 and unchecked arithmetic"),
    _m("evm.integer.underflow", "A", "Integer underflow", "unchecked-underflow",
       "accounting-manipulation"),
    _m("evm.integer.truncation", "A", "Integer truncation / casting (uint256 -> uint128)",
       "cast-truncated-limit", "accounting-manipulation",
       "a withdraw guards `uint128(amount)` against a limit but pays `amount`, so a "
       "wrapped value passes the check and breaks `cast:no-truncate`; the guarded "
       "twin compares the full-width value. The cast is modelled explicitly, not "
       "inferred from source (see the cast-inference gap)"),
    _m("evm.integer.cast-inference", "A", "Cast inference in the source model",
       "cast-truncated-limit", "accounting-manipulation",
       note="the executable pair is the class; the source front now carries the "
            "cast width (a narrowing cast truncates instead of being identity) and "
            "`sol-narrowing-cast-limit` finds the shape -- a derived "
            "`cast:no-truncate` invariant over source is not automatic"),
    _m("evm.rounding.round-up", "A", "Rounding up in the user's favour",
       "rounding-precision", "rounding-precision"),
    _m("evm.rounding.round-down", "A", "Rounding down / fee floors to zero",
       "rounding-precision", "rounding-precision"),
    _m("evm.rounding.precision-loss", "A", "Precision loss / 1 wei dust",
       "math-rounding", "rounding-precision"),
    _m("evm.decimals.mismatch", "A", "Decimal mismatch (6 vs 18)", "decimals-mismatch",
       "decimals-mismatch"),
    _m("evm.call.unchecked-return", "A", "Unchecked return value (call/send/transfer)",
       "silent-transfer-failure", "silent-transfer-failure"),
    _l("evm.call.unchecked-external", "A", "Unchecked external call",
       "sol-low-level-call",
       note="a low-level call whose success is unchecked is a static lead; the "
            "executable model covers the token-transfer consequence"),
    _l("evm.visibility.default", "A", "Default visibility (public by default)",
       "sol-default-visibility",
       "a 0.4 function with no visibility keyword is public; the rule fires on the "
       "unmarked declaration and stays silent on an explicit visibility keyword"),
    _m("evm.initializer.unprotected", "A", "Unprotected initializer / constructor",
       "authz-unprotected-init", "auth-bypass"),
    _m("evm.proxy.storage-collision", "A", "Uninitialized proxy / storage collision",
       "storage-collision", "storage-collision"),
    _m("evm.delegatecall.injection", "A", "Delegatecall injection / malicious impl",
       "delegatecall-storage-overwrite", "privilege-escalation"),
    _m("evm.selfdestruct.redeploy", "A", "Selfdestruct / CREATE2 redeploy",
       "proxy-selfdestruct", "access-control",
       note="CREATE2 redeploy is a metamorphic relation over the same address, not "
            "a target pair"),
    _m("evm.auth.tx-origin", "A", "tx.origin authentication", "tx-origin-auth",
       "access-control"),
    _m("evm.timing.timestamp", "A", "Timestamp dependence", "timing-tolerance",
       "ordering-timing"),
    _m("evm.randomness.blockhash", "A", "Blockhash / block.number randomness",
       "weak-randomness", "ordering-timing"),
    _m("evm.mev.frontrun", "A", "Front-running / MEV / sandwich", "sandwich-slippage",
       "ordering-timing"),
    _m("evm.dos.unbounded-loop", "A", "Gas griefing / DoS loop / unbounded loop",
       "unbounded-loop-dos", "denial-of-service"),
    _m("evm.balance.forced-eth", "A", "Forced ETH (selfdestruct / coinbase)",
       "selfdestruct-forced-balance", "accounting-manipulation"),
    _m("evm.balance.check-bypass", "A", "Ether balance check bypass", "vulnerable",
       "accounting-manipulation",
       note="a donation that moves the asset total is the vault-accounting / "
            "share-price shape; `receive()` plus a scalar `total` is the "
            "documented false-positive-prone spelling"),

    # -- B. Access / auth --------------------------------------------------- #
    _m("auth.missing-owner-check", "B", "Missing onlyOwner / AccessControl",
       "access-control", "access-control"),
    _m("auth.role-confusion", "B", "Role confusion / ADMIN_ROLE to anyone",
       "authz-role-confusion", "access-control"),
    _m("solana.missing-signer", "B", "Missing signer check (Solana)",
       "anchor-target", "access-control",
       note="derived from the #[derive(Accounts)] struct: a signer field the "
            "handler never asserts"),
    _m("solana.missing-owner", "B", "Missing owner check (Solana)",
       "anchor-target", "access-control"),
    _m("solana.missing-pda", "B", "Missing PDA check / fake PDA",
       "solana-pda-unchecked", "access-control",
       note="the model asserts the account the program writes and pays against "
            "is its derived address; seed hashing is the runtime's job"),
    _m("solana.account-type-confusion", "B", "Account confusion / type confusion",
       "solana-account-confusion", "access-control",
       note="the model asserts the account's type tag is checked before its "
            "fields are read as a vault; the byte layout is not modelled"),
    _m("auth.privilege-escalation", "B", "Privilege escalation (Proposer -> Executor)",
       "priv-role-escalation", "privilege-escalation"),
    _m("auth.multisig-threshold", "B", "Multisig threshold bypass",
       "sig-threshold-bypass", "signature-bypass",
       note="threshold-signing and threshold-non-owner cover the threshold and "
            "non-owner cases"),
    _m("auth.spending-limit", "B", "Spending limit bypass",
       "spending-limit", "access-control",
       "a session-key spend that ignores its cap is CERTIFIED on the vulnerable "
       "model and refused on the guarded one"),
    _m("auth.timelock-bypass", "B", "Timelock bypass", "governance-no-timelock",
       "governance-manipulation"),
    _m("auth.config-authority", "B", "Config authority takeover", "authz-wrong-actor",
       "access-control"),
    _m("aa.session-key-expiry", "B", "Session key never expires (ERC-4337)",
       "session-key-expiry", "access-control",
       note="the model asserts the validator consults the expiry; the validator's "
            "storage layout and the bundler are not modelled"),
    _m("aa.paymaster-abuse", "B", "Paymaster sponsorship abuse", "aa-paymaster-replay",
       "replay-forgery"),
    _l("aa.entrypoint-bypass", "B", "Bundler / EntryPoint bypass", "sol-paymaster-nonce"),
    _m("aa.eoa-smartwallet-confusion", "B", "EOA vs smart-wallet confusion",
       "eip7702-delegation-drain", "access-control"),

    # -- C. Signatures / crypto -------------------------------------------- #
    _m("sig.replay", "C", "Signature replay (no nonce / chainId)", "permit-replay",
       "replay-forgery"),
    _m("sig.eip712-domain", "C", "EIP-712 domain separator missing / wrong",
       "signature-domain-collision", "signature-bypass"),
    _m("sig.permit", "C", "Permit / Permit2 bypass", "permit-replay",
       "signature-bypass",
       note="EIP-2612 permit is modelled; Permit2's allowance-transfer shape is "
            "not separately named"),
    _m("sig.malleability", "C", "Signature malleability (ECDSA malleable s)",
       "signature-malleability", "signature-bypass"),
    _m("sig.deadline", "C", "No deadline / infinite deadline",
       "permit-deadline-bypass", "signature-bypass"),
    _l("sig.encodepacked-collision", "C", "Hash collision (abi.encodePacked)",
       "sol-encodepacked-collision"),
    _m("sig.ecrecover-zero", "C", "Unchecked signature (ecrecover returns 0x0)",
       "ecrecover-zero-signer", "access-control"),
    _m("fhe.uninitialized-ciphertext", "C", "FHE: uninitialized ciphertext accepted", "fhe-uninitialized-ciphertext",
       "state-inconsistency", note="an uninitialised handle read as a value"),
    _m("fhe.tampered-ciphertext", "C", "FHE: tampered ciphertext accepted", "fhe-ciphertext-integrity",
       "state-inconsistency", note="a decrypt that trusts the caller's claimed value"),
    _m("fhe.key-acl", "C", "FHE: key leak / ACL bypass (Zama style)", "fhe-acl-bypass",
       "info-disclosure", note="a decrypt allowed to a caller with no ACL grant"),
    _m("zk.proof-bypass", "C", "ZK: proof verification bypass / invalid proof accepted", "zk-proof-unbound",
       "signature-bypass", note="a proof accepted for a public input it was not computed over"),
    _m("zk.nullifier-reuse", "C", "ZK: nullifier reuse / double-spend proof", "zk-nullifier-reuse",
       "replay-forgery", note="a nullifier spent more than once"),
    _l("zk.trusted-setup", "C", "ZK: trusted setup / toxic waste leak",
       "zk-ceremony",
       note="a provenance check: a verifying key with no transcript, or a "
            "transcript whose hash matches no key, is a lead; whether the "
            "ceremony was honest is not observable"),
    _m("sig.commit-reveal", "C", "Commit-reveal bypass", "commit-reveal-mismatch",
       "ordering-timing", note="a reveal that does not hash to its commit"),
    _m("sig.vrf-randomness", "C", "VRF / randomness manipulation", "weak-randomness",
       "ordering-timing",
       note="models a weak on-chain randomness source; VRF request/fulfilment "
            "manipulation is not separately modelled"),

    # -- D. DeFi money bugs ------------------------------------------------- #
    _m("defi.deposit-inflation", "D", "Deposit inflation / donation attack",
       "vulnerable", "accounting-manipulation"),
    _m("defi.erc4626-first-depositor", "D", "ERC-4626 first-depositor attack",
       "amm-first-depositor-donation", "accounting-manipulation"),
    _m("defi.share-price", "D", "Share-price manipulation (pricePerShare)",
       "rounding-precision", "accounting-manipulation",
       note="the share-price-never-falls invariant and the rounding pair"),
    _m("defi.deposit-withdraw-mismatch", "D", "Deposit / withdraw accounting mismatch",
       "erc4626-preview-mismatch", "accounting-manipulation"),
    _m("defi.double-count", "D", "Double counting / double-spend shares",
       "portfolio-margin-double-collateral", "liquidation-bypass"),
    _m("defi.flashloan-oracle", "D", "Flash loan + oracle", "lending-oracle",
       "oracle-manipulation"),
    _m("defi.flashloan-governance", "D", "Flash loan + governance vote",
       "flashloan-governance", "governance-manipulation"),
    _m("defi.oracle-manipulation", "D", "Oracle manipulation (spot / TWAP / Chainlink)",
       "oracle-staleness", "oracle-manipulation"),
    _m("defi.oracle-stale", "D", "Stale price / liveness check missing",
       "oracle-heartbeat-zero", "oracle-manipulation"),
    _m("defi.amm-invariant", "D", "AMM invariant break (x*y=k)", "amm-slippage",
       "slippage-manipulation"),
    _m("defi.slippage", "D", "Slippage / sandwich on DEX", "sandwich-slippage",
       "slippage-manipulation"),
    _m("defi.pool-drain", "D", "Liquidity / pool drain via swap math",
       "mechanism-feedback", "oracle-manipulation"),
    _m("defi.liquidation-logic", "D", "Liquidation logic (health factor / bonus)",
       "hl-pm-liquidation", "liquidation-bypass"),
    _m("defi.bad-debt", "D", "Bad debt / insolvent borrow",
       "lending-borrow-zero-collateral", "unbacked-debt"),
    _m("defi.interest-manipulation", "D", "Interest rate / utilization manipulation",
       "cross-protocol-unguarded-rate", "cross-protocol-trust",
       note="a rate any caller can set; utilization-curve manipulation is not "
            "separately modelled"),
    _m("defi.rebase-accounting", "D", "Rebase token accounting", "wrapper-stale-rate",
       "accounting-manipulation"),
    _m("defi.fee-on-transfer", "D", "Fee-on-transfer token bug", "fee-on-transfer",
       "silent-transfer-failure"),
    _m("defi.allowance-drain", "D", "Approval / infinite allowance drain",
       "allowance-reuse", "signature-bypass"),
    _m("defi.harvest-theft", "D", "Vault / strategy harvest theft",
       "harvest-unbacked", "accounting-manipulation",
       note="the model asserts the asset total only rises by what was transferred "
            "in; the fee-share split itself is the guarded twin's `report`"),
    _m("defi.reward-inflation", "D", "Yield / rewards inflation",
       "reward-manipulation", "reward-manipulation"),
    _m("defi.lst-restaking", "D", "LST / restaking: slashing / exchange rate",
       "lst-stale-exchange-rate", "asset-theft",
       "a staker redeems at their entry price, so after a permissionless loss "
       "report the first to leave is paid more than the backing holds and breaks "
       "`lst:exchange-rate`; the guarded twin pays at the live rate"),
    _m("defi.lst-withdrawal-queue", "D", "LST withdrawal-queue bypass",
       "lst-queue-bypass", "ordering-timing",
       note="the model is the queue's ordering, not the LST's rate or its "
            "unbonding period"),
    _l("defi.uniswap-v4-hook", "D", "Uniswap v4 hook (malicious / ordering / drain)",
       "primitive:univ4-hook-drain",
       "priced in the market sandbox as the `univ4` venue (an untrusted hook drains "
       "the singleton); source detection of a hook's trust is not automatic"),
    _l("defi.intent-solver", "D", "Intent / solver (bad execution / replay)",
       "primitive:order-dependence",
       note="the manipulation catalog names the primitive; no executable pair yet"),

    # -- E. Bridge / cross-chain ------------------------------------------- #
    _m("bridge.message-spoof", "E", "Bridge message spoofing", "bridge-message-spoof",
       "cross-chain-replay"),
    _m("bridge.cross-chain-replay", "E", "Cross-chain replay", "cross-chain-replay",
       "cross-chain-replay"),
    _x("bridge.relayer-collusion", "E", "Relayer / validator collusion",
       "a relayer or validator majority is the trusted-party privilege the "
       "unprivileged-attacker model excludes, so no local engine can decide it",
       "centralization",
       note="what is in scope is the *consequence*: a bridge whose message "
            "verification trusts a threshold the attacker cannot reach is the "
            "`bridge-message-spoof` model's territory"),
    _m("bridge.wrapped-native-confusion", "E", "Native token wrapping confusion (ETH vs WETH)",
       "wrapped-native-backing", "accounting-manipulation",
       "an unwrap that pays native without burning wrapped breaks "
       "`wrap:native-backing`; the guarded twin burns and holds"),
    _m("bridge.lock-mint-mismatch", "E", "Lock / mint mismatch", "bridge-remote-credit",
       "cross-chain-replay"),
    _m("bridge.burn-release-mismatch", "E", "Burn / release mismatch",
       "bridge-remote-credit", "cross-chain-replay"),
    _m("bridge.chainid", "E", "ChainId not checked", "cross-chain-signature-replay",
       "cross-chain-replay"),
    _m("bridge.dest-chain", "E", "Destination chain not checked", "cross-chain-replay",
       "cross-chain-replay"),
    _m("solana.cpi-malicious-program", "E", "CPI: malicious program called",
       "anchor-target", "access-control",
       note="the cpi-program-id invariant: an invoke with no program-id check"),
    _m("solana.cpi-tampered-accounts", "E", "CPI: tampered accounts / instruction data",
       "solana-cpi-accounts", "access-control",
       note="the model binds the CPI's source account to the signer; the "
            "instruction data itself is not modelled"),
    _l("solana.alt-not-frozen", "E", "CPI: lookup table not frozen",
       "solana-txcheck",
       note="an offline plan check: an ALT that is used and not frozen, or one "
            "that supplies a signer, is a lead"),
    _m("l2.fraud-proof-bypass", "E", "L2 sequencer / fraud proof bypass",
       "l2-withdraw-before-finality", "cross-chain-replay",
       "a withdrawal released with no finalised proof breaks `l2:proof-finalised`; "
       "the guarded twin requires the proof. The sequencer-uptime model stays the "
       "complementary stale-price pair"),
    _l("l2.withdrawal-mismatch", "E", "L2 withdrawal / deposit mismatch",
       "primitive:queue-window"),

    # -- F. Governance / token --------------------------------------------- #
    _m("gov.flashloan-vote", "F", "Governance flash-loan vote", "flashloan-governance",
       "governance-manipulation"),
    _m("gov.proposal-hijack", "F", "Proposal hijack / threshold bypass",
       "governance-proposer-zero", "governance-manipulation"),
    _m("gov.voting-power", "F", "Voting power manipulation",
       "governance-vote-zero-weight", "governance-manipulation"),
    _l("token.infinite-mint", "F", "Token mint without cap / infinite mint",
       "sol-unguarded-mint",
       note="a static lead on Solidity; the JS/TS and Python models derive "
            "supply-authorization and execute it"),
    _m("token.burn-bypass", "F", "Token burn bypass",
       "token-burn-bypass", "accounting-manipulation",
       note="the model asserts the supply covers every balance after a burn; the "
            "allowance path of `burnFrom` is the same invariant"),
    _m("token.transfer-tax-bypass", "F", "Transfer tax / blacklist bypass",
       "fee-on-transfer", "silent-transfer-failure"),
    _m("rwa.mint-without-backing", "F", "KYC / RWA mint without backing",
       "fabricated-collateral", "unbacked-debt"),
    _m("token.vesting-bypass", "F", "Vesting / lock bypass", "timing-cliff",
       "ordering-timing"),
    _m("token.airdrop-merkle", "F", "Airdrop / Merkle proof bypass",
       "merkle-claim", "replay-forgery",
       "a claim that never records the claimant breaks `merkle:claimed-once`; the "
       "guarded twin refuses a second claim. Leaf-binding is the same claimed-once "
       "shape here, not a separate model"),
    _m("token.staking-double-claim", "F", "Staking rewards double-claim",
       "reward-double-claim", "reward-manipulation"),

    # -- G. Solana specific ------------------------------------------------- #
    _l("solana.rent-close-drain", "G", "Rent exemption / close account drain", "anchor-close-unbound",
       note="a `close` into a destination not bound to an authority"),
    _l("solana.fake-mint", "G", "Token account fake mint", "anchor-mint-unbound",
       note="a token account whose mint is not constrained"),
    _l("solana.sysvar-manipulation", "G", "Sysvar manipulation (Clock / Rent)", "anchor-sysvar-unchecked",
       note="a Clock/Rent account typed as a raw account"),
    _l("solana.init-if-needed", "G", "Anchor init vs init_if_needed confusion", "anchor-init-if-needed",
       note="`init_if_needed` on a one-shot security account"),
    _l("solana.unchecked-account", "G", "Anchor UncheckedAccount abuse",
       "anchor-unchecked-writable-account"),
    _l("solana.seeds-bump", "G", "Anchor seeds / bump wrong", "anchor-pda-unchecked",
       note="a written vault/state with no seeds/address binding"),
    _l("solana.token2022-hook", "G", "SPL Token-2022 (transfer hook / confidential)", "anchor-token2022-unvalidated",
       note="a Token-2022 hook/extension with no validation"),
    _l("solana.tx-buffer-dos", "G", "Batch / transaction buffer DoS",
       "solana-txcheck",
       note="an offline plan check: a transaction over the 1232-byte packet "
            "limit or the 64-account lock limit is a lead"),
    _l("solana.multisig-membership", "G", "Multisig membership / threshold change", "anchor-multisig-unchecked",
       note="a membership/threshold change with no signer consent"),

    # -- H. 2025-2026 new --------------------------------------------------- #
    _l("ai.agent-prompt-injection", "H", "AI agent: prompt injection",
       "prompt-boundary",
       note="a template check: untrusted content that enters a prompt without "
            "the framing boundary is a lead; the agent's runtime is not run"),
    _m("ai.agent-oracle-lie", "H", "AI agent: agent oracle lies",
       "ai-oracle-unbounded", "oracle-manipulation",
       "a consumer that adopts any answer breaks `ai-oracle:answer-bounded`; the "
       "off-chain model, its prompt and its data are out of scope"),
    _l("ai.agent-signs-malicious", "H", "AI agent: agent signs a malicious tx",
       "rwys-evm",
       note="the read-what-you-sign check: calldata that does not match the "
            "declared intent, or grants a standing approval, is a lead"),
    _m("ai.oracle-unvalidated", "H", "AI oracle: fake price, no validation",
       "ai-oracle-unbounded", "oracle-manipulation",
       "an answer outside the sanity band is adopted on the vulnerable model and "
       "refused on the guarded one (the answer is modelled as an input)"),
    _l("intent.malleability", "H", "Intent malleability", "primitive:order-dependence"),
    _l("intent.solver-frontrun", "H", "Solver front-running", "primitive:frontrun"),
    _m("intent.expiry-bypass", "H", "Intent expiry bypass", "timing-expiry",
       "ordering-timing"),
    _m("restaking.slashing-bypass", "H", "Restaking: AVS slashing bypass",
       "restaking-slash-bypass", "accounting-manipulation",
       note="the model is the offence-to-slash lifecycle and the unbonding hold; "
            "the AVS's own fraud proof is not modelled"),
    _x("restaking.operator-collusion", "H", "Restaking: operator collusion",
       "a colluding operator majority holds the privilege the unprivileged "
       "attacker model excludes",
       "centralization",
       note="the unprivileged shape (one operator escaping a slash) is modelled "
            "as `restaking-slash-bypass`"),
    _m("restaking.points-inflation", "H", "Restaking: points inflation",
       "reward-manipulation", "reward-manipulation"),
    _m("rwa.offchain-unbacked", "H", "RWA: off-chain asset not backed",
       "fabricated-collateral", "unbacked-debt"),
    _m("fhe.ciphertext-malleability", "H", "FHE: ciphertext malleability", "fhe-ciphertext-integrity",
       "state-inconsistency", note="a tampered ciphertext changes the result"),
    _m("fhe.decryption-oracle", "H", "FHE: decryption oracle", "fhe-acl-bypass",
       "info-disclosure", note="a decryption granted to an unauthorized address"),
    _m("zk.coprocessor-wrong-state", "H", "ZK coprocessor: proof for wrong state", "zk-proof-unbound",
       "signature-bypass", note="a proof for one state authorising another"),
    _x("mev.builder-censorship", "H", "MEV-Boost: builder censorship / proposer steals",
       "censorship and proposer theft are decided by the block market's "
       "participants, not by any contract the engine can read",
       "market-structure",
       note="the on-chain part (an ordering-dependent payout) is priced by "
            "`blackheart market simulate`"),
    _m("aa.7702-delegation", "H", "ERC-7702: delegation hijack / EOA code injection",
       "eip7702-delegation-drain", "access-control"),
    _m("aa.4337-paymaster-griefing", "H", "ERC-4337 v0.8: paymaster gas griefing",
       "aa-paymaster-replay", "replay-forgery"),
    _m("aa.session-key-replay", "H", "ERC-4337: session key replay",
       "session-key-replay", "replay-forgery",
       note="the model asserts one authorisation executes once; the signature "
            "scheme and the bundler are not modelled"),
    _m("chainabstraction.account-confusion", "H", "Chain abstraction: cross-chain account confusion",
       "chain-account-confusion", "cross-chain-replay",
       note="the model asserts a message's target chain is part of its identity; "
            "the remote chain's execution is not modelled"),
    _m("v4.singleton-state", "H", "Uniswap v4 singleton: pool state confusion",
       "v4-pool-confusion", "state-inconsistency",
       "state keyed by the currency instead of the pool id breaks `v4:pool-isolated`; "
       "the guarded twin keys by pool"),
    _m("v4.lock-unlock", "H", "Uniswap v4: lock / unlock bypass",
       "v4-unlock-imbalance", "accounting-manipulation",
       "an unlock that releases the lock with a delta outstanding breaks "
       "`v4:balanced-at-unlock`; the guarded twin refuses until every delta is zero"),
    _l("solana.blinks-phishing", "H", "Solana Blinks / Actions: phishing action",
       "rwys-solana",
       note="the check decodes a legacy message and reports a program or "
            "instruction the action never named; the Blink's metadata is not "
            "fetched"),
    _m("token2022.confidential-leak", "H", "Token-2022 confidential: amount leak",
       "token2022-confidential", "info-disclosure",
       note="the model asserts no plaintext amount is recorded; the "
            "zero-knowledge proof and the auditor key are not modelled"),
    _x("l2.based-rollup-preconf", "H", "L2 based rollup: preconfirmation / sequencer bribery",
       "a preconfirmation is a promise by a sequencer, not a state transition a "
       "contract enforces, so no local engine can falsify it",
       "market-structure",
       note="the contract-side consequence (a withdrawal released before "
            "finality) is modelled as `l2-withdraw-before-finality`"),

    # -- I. Web / off-chain ------------------------------------------------- #
    _l("web.secret-in-repo", "I", "API key leak / private key in repo",
       "secret-private-key",
       note="plus the gitleaks adapter and the generic secret pack"),
    _l("web.rpc-indexer-lie", "I", "RPC / indexer lies (frontend shows wrong balance)",
       "chain-truth",
       note="the check compares the same read from independent endpoints; a "
            "single endpoint is INCOMPLETE, never clean"),
    _l("web.ipfs-metadata", "I", "IPFS / metadata tampering",
       "metadata-integrity",
       note="the check compares the fetched content to the hash it is given; a "
            "token that commits to no hash is BLOCKED, not clean"),
    _l("web.read-what-you-sign", "I", "Frontend: read-what-you-sign bypass",
       "rwys-evm",
       note="the check compares the decoded calldata to the declared intent; it "
            "cannot see what the UI actually rendered"),
    _l("web.dns-hijack", "I", "DNS / domain hijack for frontend",
       "dns-integrity",
       note="an observation of DNSSEC/CAA/addresses now; it is not proof of a "
            "hijack and does not see a registrar compromise"),
    _m("web.cors", "I", "CORS with credentials on a dApp API", "mcp-cors",
       "cors-credential-leak",
       note="the live web probe also covers reflected-origin CORS"),
    _l("web.xss", "I", "XSS on a dApp", "js-xss-innerhtml",
       note="plus the web-probe reflected-XSS family and the DOM sinks in the "
            "web pack"),

    # -- Out-of-scope by kind: the classes the live incident corpus names most.
    # Reconciliation against the feed (`taxonomy.feed`) showed ~330 incidents on
    # classes no row declared -- not because they are unmodelled, but because
    # they are not contract state machines at all. Each is declared here with the
    # kind it belongs to, so it is counted, never silently absent.
    _x("key.private-key-compromise", "B",
       "Private key / hot wallet / deployer key compromise",
       "a stolen key signs a valid transaction, so every guard the source has is "
       "satisfied; the defect is custody, not code",
       "infrastructure",
       note="detected operationally (key custody, multisig, HSMs), not by a "
            "source model"),
    _x("key.weak-key", "B", "Weak key generation / key brute force",
       "the key's entropy is the defect, and it is not in the contract source",
       "infrastructure"),
    _x("key.session-key-compromise", "B",
       "Session key compromise (the key, not its expiry)",
       "a leaked session key is a custody failure; the *expiry* defect is "
       "modelled separately as `aa.session-key-expiry`",
       "infrastructure"),
    _x("key.validator-compromise", "E", "Validator key compromise",
       "validator control is infrastructure; a compromised validator key is a "
       "custody failure, not a state transition a contract enforces",
       "infrastructure",
       note="collusion by a validator majority is `bridge.relayer-collusion`"),
    _x("web.infrastructure-compromise", "I",
       "DNS / frontend / CDN / database / supply-chain / malware compromise",
       "the name resolves elsewhere, the interface was replaced, or the build "
       "was tampered with; no contract ran or the code that ran was not the code "
       "reviewed",
       "infrastructure",
       note="`web.dns-hijack` observes DNSSEC/CAA; an actual hijack is custody"),
    _x("social.phishing", "I",
       "Phishing / social engineering / impersonation / address poisoning / "
       "blind signing",
       "a human was induced to sign; the contract behaved exactly as written",
       "social-engineering",
       note="`web.read-what-you-sign` checks calldata against a declared intent, "
            "which is the closest a local check gets"),
    _x("rug.operator-exit", "F",
       "Rug pull / backdoor / exit scam",
       "the operator's own authority acted as designed; this is a trust and "
       "disclosure finding, not an unprivileged attack",
       "centralization",
       note="a backdoor reachable by an *unprivileged* caller is modelled as an "
            "authorization class instead"),
    _x("mm.bot-strategy", "D", "Market-maker bot strategy exploited",
       "a third-party bot's own strategy was exploited; no protocol state "
       "transition is at fault",
       "market-structure"),
    _x("compiler.miscompilation", "A", "Compiler miscompilation (solc / Vyper bug)",
       "the model reads source; a miscompilation is not visible in the source it "
       "reads",
       "infrastructure",
       note="a pinned compiler and a bytecode recompile bind what actually "
            "deployed (`deployment bind`), which detects drift but not a "
            "miscompile"),
    _m("evm.memory-offset-overwrite", "H",
       "Router: caller-chosen memory offset overwrites the free pointer",
       "memory-offset-overwrite", "state-inconsistency",
       "the model proves the write and the executed call diverge; a real router's "
       "storage layout and returndata copy must be replayed on the target"),
    _m("evm.multicall-msgvalue-reuse", "A",
       "Router: multicall reuses one msg.value across every sub-call",
       "multicall-msgvalue-reuse", "state-inconsistency",
       "the model proves one payment is credited per entry; a real router's "
       "delegatecall loop and its accounting must be replayed"),
    _m("sig.permit-griefing", "C",
       "Permit front-run: a public nonce is consumed, the victim's tx reverts",
       "permit-griefing", "denial-of-service",
       "the model is a griefing liveness property; it does not price the victim's "
       "re-signing cost and assumes the permit signature is visible in the mempool"),
    _m("evm.gas-griefing", "A",
       "Gas griefing: a full-gas forward leaves no room for the caller's cleanup",
       "gas-griefing-63-64", "denial-of-service",
       "the 63/64 rule is replayed on a real EVM (tests/test_gas_griefing_live.py); "
       "a specific target's own gas schedule and cleanup cost must still be "
       "measured to price the effect on it"),
    _m("bridge.rate-limit-bypass", "E",
       "Bridge rate limit enforced per transaction, not per window",
       "rate-limit-bypass", "cross-chain-replay",
       "the model carries a refilling bucket and a sliding-window invariant; a "
       "target's own refill parameters and cross-chain accounting must be read "
       "from its source"),
    _m("evm.selector-clash", "A",
       "Proxy selector clash shadows an implementation function",
       "selector-clash", "access-control",
       "the clash is computed from the tree's own signatures "
       "(blackheart selector-clash); which contract dispatches first still needs "
       "the deployed proxy's dispatch order"),
)

REGISTRY: dict[str, BugClass] = {bug.key: bug for bug in _TABLE}


# --------------------------------------------------------------------------- #
# Queries
# --------------------------------------------------------------------------- #

def all_classes() -> tuple[BugClass, ...]:
    return _TABLE


def get(key: str) -> BugClass | None:
    return REGISTRY.get(key)


def by_status(status: str) -> tuple[BugClass, ...]:
    return tuple(bug for bug in _TABLE if bug.status == status)


def by_section(section: str) -> tuple[BugClass, ...]:
    return tuple(bug for bug in _TABLE if bug.section == section)


def counts() -> dict[str, int]:
    out = {status: len(by_status(status)) for status in STATUSES}
    out["total"] = len(_TABLE)
    out["sections"] = len({bug.section for bug in _TABLE})
    return out


def out_of_scope() -> tuple[BugClass, ...]:
    """The classes this engine must never claim, with where each belongs."""
    return tuple(sorted(by_status(OUT_OF_SCOPE), key=lambda b: (b.section, b.key)))


def covered() -> int:
    """Rows this engine can say something about: modelled plus lead."""
    return len(by_status(MODELLED)) + len(by_status(LEAD))


def gaps() -> tuple[BugClass, ...]:
    """The classes BLACKHEART does not open, ranked by section then key."""
    return tuple(sorted(by_status(NAMED_GAP), key=lambda b: (b.section, b.key)))


def as_dict() -> dict:
    return {"verified_at": VERIFIED_AT, "counts": counts(),
            "classes": [bug.to_dict() for bug in _TABLE]}


def render_markdown(*, section: str | None = None,
                    status: str | None = None) -> str:
    rows = _TABLE
    if section:
        rows = tuple(bug for bug in rows if bug.section == section)
    if status:
        rows = tuple(bug for bug in rows if bug.status == status)
    summary = counts()
    lines = [
        "# Bug-class coverage",
        "",
        f"{summary['total']} attack classes across {summary['sections']} sections, "
        f"verified {VERIFIED_AT}: {summary[MODELLED]} modelled, "
        f"{summary[LEAD]} lead only, {summary[NAMED_GAP]} named gaps, "
        f"{summary[OUT_OF_SCOPE]} out of scope.",
        "",
        "A class is MODELLED only when an executable vulnerable/guarded pair (or a "
        "derived model) exists; a LEAD produces a statically triaged lead; a "
        "NAMED_GAP is counted and carries the next action that would open it; an "
        "OUT_OF_SCOPE row needs a trusted-party adversary and names where the "
        "finding belongs instead. "
        "A model is a representative of its class, never proof the class is absent.",
        "",
        "| class | section | status | what covers it | next action |",
        "|---|---|---|---|---|",
    ]
    for bug in rows:
        if bug.status == MODELLED:
            covers = f"{bug.model} ({bug.category})"
            if bug.note:
                covers += f" -- {bug.note}"
            action = ""
        elif bug.status == LEAD:
            covers = f"lead: {bug.lead}"
            if bug.note:
                covers += f" -- {bug.note}"
            action = ""
        elif bug.status == OUT_OF_SCOPE:
            covers = f"not this engine: {bug.reason}"
            action = f"belongs to {bug.belongs_to}"
            if bug.note:
                covers += f" -- {bug.note}"
        else:
            covers = bug.reason
            action = bug.next_action
        lines.append(f"| {bug.title} | {bug.section} | {bug.status} | "
                     f"{covers.replace('|', '/')} | {action.replace('|', '/')} |")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# The check every layer runs
# --------------------------------------------------------------------------- #

def _lead_sources() -> set[str]:
    """Every id a LEAD row may name, gathered from the code that defines them."""
    sources: set[str] = set()
    from ..scan import all_rules

    sources.update(rule.name for rule in all_rules())
    try:
        from ..ingest.rust_flags import RUST_RULES

        sources.update(rule.name for rule in RUST_RULES)
    except Exception:  # pragma: no cover - the registry must exist
        pass
    try:
        from ..manipulation.catalog import BY_ID

        sources.update(f"primitive:{key}" for key in BY_ID)
    except Exception:  # pragma: no cover
        pass
    try:
        from ..checks import check_ids

        sources.update(check_ids())
    except Exception:  # pragma: no cover - the registry must exist
        pass
    return sources


def _model_sources() -> set[str]:
    from ..invariants.registry import TARGET_SPECS

    return {spec.name for spec in TARGET_SPECS} | set(DERIVED_MODELS)


def validate() -> None:
    """Refuse an inconsistent ledger, or raise ``RuntimeError``.

    A ledger that names a model or a rule which no longer exists is worse than
    no ledger: it claims coverage that the code does not have. The checks are
    therefore resolved against the live registry, the live rule packs and the
    live objective catalogue -- never against a hand-maintained copy.
    """
    problems: list[str] = []
    seen: set[str] = set()
    models = _model_sources()
    leads = _lead_sources()

    from ..objectives import available_categories

    categories = set(available_categories())

    for bug in _TABLE:
        if bug.key in seen:
            problems.append(f"{bug.key}: duplicate key")
        seen.add(bug.key)
        if bug.section not in SECTIONS:
            problems.append(f"{bug.key}: unknown section {bug.section!r}")
        if bug.status not in STATUSES:
            problems.append(f"{bug.key}: unknown status {bug.status!r}")
            continue
        if not bug.title:
            problems.append(f"{bug.key}: no title")
        if bug.status == MODELLED:
            if bug.model not in models:
                problems.append(f"{bug.key}: model {bug.model!r} does not exist")
            if bug.category not in categories:
                problems.append(
                    f"{bug.key}: category {bug.category!r} is not an objective category")
            if bug.lead or bug.reason or bug.next_action:
                problems.append(f"{bug.key}: a MODELLED row carries gap/lead fields")
        elif bug.status == OUT_OF_SCOPE:
            if not bug.reason or not bug.belongs_to:
                problems.append(f"{bug.key}: an OUT_OF_SCOPE row needs a reason and "
                                f"where the finding belongs")
            if bug.belongs_to and bug.belongs_to not in OUT_OF_SCOPE_KINDS:
                problems.append(f"{bug.key}: belongs_to {bug.belongs_to!r} is not one "
                                f"of {OUT_OF_SCOPE_KINDS}")
            if bug.model or bug.lead or bug.next_action:
                problems.append(f"{bug.key}: an OUT_OF_SCOPE row carries model/lead/"
                                f"next-action fields")
        elif bug.status == LEAD:
            if bug.lead not in leads:
                problems.append(f"{bug.key}: lead {bug.lead!r} does not exist")
            if bug.model or bug.reason or bug.next_action:
                problems.append(f"{bug.key}: a LEAD row carries model/gap fields")
        else:  # NAMED_GAP
            if not bug.reason or not bug.next_action:
                problems.append(f"{bug.key}: a NAMED_GAP needs a reason and a next action")
            if bug.model or bug.lead:
                problems.append(f"{bug.key}: a NAMED_GAP names a model or a lead")

    for section in SECTIONS:
        if not by_section(section):
            problems.append(f"section {section} has no rows")

    if problems:
        raise RuntimeError("bug-class ledger is inconsistent: " + "; ".join(problems))


def coverage_gaps() -> Iterable[BugClass]:
    """The named gaps, as the backlog an operator works down."""
    return gaps()
