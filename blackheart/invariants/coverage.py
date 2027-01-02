"""Attack-class model coverage: which objective categories the engine can *break*.

The invariant engine can only find a bug in a class it has an **executable model**
for -- a vulnerable target and its guarded control. An objective category with no
model is invisible to *every* search strategy (random, adaptive, coverage-guided,
and even the bounded-exhaustive certifier), because there is no state, no
operation, and no invariant to explore. That is the deepest way a hunter misses a
bug: not a weak search, but no target at all.

This module is the single, machine-checkable map from an objective category to the
executable model that covers it, so the gap can never be *silent*. It is honest by
construction:

  * a category is ``MODELLED`` only when the registry actually holds a
    vulnerable/guarded pair of the declared kind -- the claim is resolved against
    :data:`blackheart.invariants.registry.TARGET_SPECS`, not asserted by hand;
  * a category with no model is ``UNMODELLED`` and reported as a gap, never
    quietly omitted;
  * a model is a **representative** of its class, not exhaustive coverage: one
    vulnerable/guarded pair proves the engine can break the class, not that every
    instance of it is caught. The ledger says so rather than implying a guarantee.

``blackheart coverage`` renders it; ``coverage_report()`` is the machine form. The
companion doctrine (:data:`blackheart.mindset.MODEL_DOCTRINE`) carries the rule to
every agent and every mission.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from ..objectives import available_categories
from .registry import TARGET_SPECS

# Objective category -> the registry *kind* whose vulnerable/guarded pair covers
# it. Kept here as the single source of truth; the targets themselves are resolved
# from the registry so a removed or renamed target shows up as a gap.
CATEGORY_KIND: dict[str, str] = {
    "asset-theft": "erc4626",
    "accounting-manipulation": "erc4626",
    "unbacked-debt": "oracle",
    "oracle-manipulation": "oracle",
    "replay-forgery": "permit",
    "signature-bypass": "permit",
    "auth-bypass": "proxy",
    "privilege-escalation": "proxy",
    "state-inconsistency": "reentrancy",
    "callback-reentrancy": "reentrancy",
    "cross-contract": "cross-contract",
    "access-control": "access-control",
    "rounding-precision": "rounding",
    "ordering-timing": "timing",
    "info-disclosure": "info",
    "liquidation-bypass": "portfolio-margin",
    "cross-protocol-trust": "cross-protocol",
    "cross-chain-replay": "cross-chain",
    "slippage-manipulation": "amm",
    "silent-transfer-failure": "silent-transfer",
    "governance-manipulation": "governance",
    "denial-of-service": "griefing",
    "reward-manipulation": "reward",
    "storage-collision": "storage-collision",
    "decimals-mismatch": "decimals",
    # MCP-server classes. All five are executable authorization-logic models; the
    # three that need a live tenant/token/consent carry a LIVE_VALIDATION caveat.
    "cors-credential-leak": "mcp-cors",
    "token-audience-confusion": "mcp-audience",
    "mcp-consent-bypass": "mcp-consent",
    "mcp-cross-tenant-disclosure": "mcp-tenant",
    "mcp-scope-overreach": "mcp-scope",
}

#: Categories that carry **additional** executable models beside the primary kind.
#: The primary kind is the canonical representative (``CATEGORY_KIND``); an extra
#: kind is a second, independently registered vulnerable/guarded pair that proves
#: the engine can break a *shape* of the same class. It is additive: the primary
#: mapping is never replaced, so no existing claim is weakened.
CATEGORY_EXTRA_KINDS: dict[str, tuple[str, ...]] = {
    "denial-of-service": ("liveness-dos", "permit-griefing",
                          "gas-griefing-63-64"),
    "oracle-manipulation-extra": (),
    "oracle-manipulation": ("flash-atomic", "stake-rate-gap", "sequencer-stale-price",
                            "tick-range-manipulation", "mechanism-feedback",
                            "ai-oracle"),
    "accounting-manipulation": ("stake-rate-gap", "liability-drain", "burn",
                                "harvest", "restaking",
                                "fabricated-collateral", "ledger-desync",
                                "valuation-inconsistency", "mechanism-feedback",
                                "wrap", "cast", "v4-lock", "credit-loop"),
    "unbacked-debt": ("native-yield-mint", "bridge-remote-credit",
                      "bridge-fill-replay",
                      "fabricated-collateral", "valuation-inconsistency",
                      "param-unvalidated", "credit-loop"),
    "asset-theft": ("native-yield-mint", "bridge-remote-credit",
                    "valuation-inconsistency", "mechanism-feedback", "lst"),
    "cross-chain-replay": ("chain-account",
"bridge-remote-credit", "bridge-message-spoof",
                           "pq-verifier-domain", "l2", "rate-limit-bypass"),
    "replay-forgery": ("session-replay",
"aa-paymaster-replay", "pq-rotation", "merkle"),
    "signature-bypass": ("aa-paymaster-replay", "pq-legacy-claim",
                         "pq-verifier-domain"),
    "auth-bypass": ("eip7702-delegation-drain", "pq-legacy-claim"),
    "access-control": ("session-expiry", "solana-pda", "solana-account",
                       "solana-cpi",
"eip7702-delegation-drain", "session-key", "selector-clash"),
    "callback-reentrancy": ("transient-guard-reentry",),
    "state-inconsistency": ("transient-guard-reentry", "v4-pool",
                            "memory-offset-overwrite", "multicall-msgvalue-reuse"),
    # 2026: a reward paid on gross volume with no cost (Drift, "artificial trading").
    "reward-manipulation": ("wash-trade-reward",),
    # Numerics-defined defects: the property is about the arithmetic, not the
    # state flow, so a second engine (the exact-rational differential) executes
    # the same pair. Additive: the primary ``rounding`` model is unchanged.
    "rounding-precision": ("math-rounding", "math-iteration"),
}

# A representative note per kind: what the model actually demonstrates. This keeps
# the ledger from implying that one pair exhausts the class.
KIND_NOTE: dict[str, str] = {
    "solana-pda": "a program that writes and pays against an account the caller "
                  "names instead of the PDA it derives",
    "solana-account": "an account read as a vault because ownership is checked "
                      "but the type tag is not",
    "solana-cpi": "a CPI built from a caller-supplied account list, so the callee "
                  "debits an account the signer does not own",
    "token2022": "a confidential transfer that records the plaintext amount "
                 "beside the commitment",
    "burn": "a burn that lowers the supply without debiting the burner, so the "
            "remaining balances are no longer covered",
    "harvest": "a harvest credited on the strategy's own report with no transfer "
               "behind it, so the harvester redeems value the vault never received",
    "restaking": "an operator that exits between a reported offence and the slash, "
                 "so the slash finds no stake to seize",
    "lst-queue": "a withdrawal queue served last-in-first-out, so a later request "
                 "is paid while an earlier one is stranded",
    "session-expiry": "a session key that keeps spending past its expiry",
    "session-replay": "an authorised call that never consumes its nonce, so one "
                      "authorisation executes twice",
    "chain-account": "a bridge message identified by its nonce only, so one "
                     "addressed to another chain is credited here",
    "wrap": "an unwrap that pays native without burning the wrapped token, so the "
            "wrapped supply is no longer backed by the native it claims",
    "merkle": "a claim that pays without recording the claimant, so one proof is "
              "redeemed twice",
    "session-key": "a delegated spender that never enforces its cap or expiry",
    "l2": "a withdrawal released before the message is finalised, with no proof "
          "that the originating chain settled it",
    "cast": "a narrowing conversion compared against a limit while the full-width "
            "value is paid, so a wrapped amount passes the check",
    "lst": "a redemption paid at the staker's entry rate after a loss, so the first "
           "to leave takes more than the backing holds",
    "v4-lock": "a singleton lock released while a caller's delta is still "
               "outstanding, so taken tokens are never settled",
    "v4-pool": "pool state keyed by the currency instead of the pool id, so one "
               "pool's operation debits another pool's backing",
    "ai-oracle": "a consumer that adopts any answer an off-chain model returns, "
                 "with no sanity band on the value it acts on",
    "erc4626": "share-accounting / first-depositor inflation / unchecked balance arithmetic; "
               "a fee multiplication that wraps; a deposit above the cap; a redeem that "
               "pays less than previewRedeem; a zero-asset deposit that mints a share; "
               "a zero-share withdrawal that pays out; a deposit to a zero receiver that "
               "burns shares; a zero-asset redeem that burns shares; a deposit that spends "
               "a third party's assets; a withdraw to address(0) that burns shares; a deposit "
               "to address(this) that parks shares; a redeem to address(0) that burns shares; a "
               "zero-asset deposit that charges a fee; a withdraw with no owner",
    "wrapper": "wrapper-share vs rebasing-underlying divergence; shares minted at a "
               "stale cached rate",
    "oracle": "borrow priced by a manipulable spot oracle, or by a stale feed with "
              "no freshness check; a fallback to spot when the TWAP is unavailable; "
              "a zero price accepted; an answer from an incomplete round; an "
              "uninitialised round (roundId == 0); a feed with no heartbeat; a round "
              "that regresses; a feed with no decimals",
    "permit": "single-use signed authorization; an allowance that is never decremented; "
              "a malleable signature that bypasses a used-bytes check; an expired "
              "signature accepted past its deadline; a signature not bound to the "
              "function selector; a zero deadline treated as never expiring",
    "proxy": "re-callable initializer / an unguarded upgrade entry point; an arbitrary "
             "call to a caller-supplied target; a delegatecall that overwrites the "
             "owner slot; a selfdestruct in the implementation destroys the proxy",
    "reentrancy": "callback-before-effects; a view read mid-callback returns an "
                  "inconsistent price; a sibling function re-entered mid-callback; "
                  "a native-transfer receive() re-enters; an ERC721 safeTransferFrom "
                  "callback re-enters; an ERC1155 batch redeem pays per item but "
                  "debits once; a delegatecall loop re-entered",
    "cross-contract": "consumer trusts a second contract's report across a trust "
                      "boundary; a reporter registration with no identity check",
    "cross-protocol": "consumer prices off a second contract's self-reported holdings; "
                      "a rate any caller can set",
    "access-control": "ungated privileged state write; a tx.origin gate a phishing "
                      "contract passes; an unchecked ecrecover that accepts the zero "
                      "address; an unguarded renounceOwnership",
    "rounding": "share issuance that rounds in the user's favour; a fee that floors "
                "to zero",
    "math-iteration": "a Newton/fixed-point solver that stops after a fixed number of "
                      "steps, so at the top of its domain it returns a value that is "
                      "not the root it claims to be; the declared invariant is the "
                      "solver's own residual bound, asserted by the exact-rational "
                      "differential because no state machine can express it",
    "math-rounding": "a conversion that rounds up on both sides of a round trip, so a "
                     "deposit and an immediate withdrawal returns more than it brought; "
                     "the exact-rational differential shows the integer implementation "
                     "deviating from its own real-number formula",
    "timing": "an operation accepted after its deadline (expiry race); a claim before "
              "the vesting cliff; an allowance reduction the spender front-runs; "
              "a timestamp tolerance a miner can exploit",
    "info": "object read gated on authentication, not ownership (IDOR); a getter that "
            "returns the contract secret",
    "portfolio-margin": "cross-margin solvency / liquidation LTV; a liquidation that "
                        "seizes a bonus on the debt without capping at the collateral held; "
                        "the same collateral counted twice; a self-liquidation of a "
                        "healthy position; a repay that debits the onBehalfOf account; a zero "
                        "borrow that pays out; a zero-amount repay that clears debt; a zero-debt "
                        "liquidation that seizes collateral; a repay that credits address(0); a borrow "
                        "that credits address(0); a borrow with no collateral; a liquidation that seizes "
                        "nothing; a supply of zero assets; a withdraw of zero that closes the position",
    "outcome": "prediction-market merge accounting; a payout to the losing side",
    "cross-chain": "replay / wrong-domain execution of a bridge message; a signature "
                   "with no chainId replayed on another chain",
    "amm": "swap output that ignores the input, decreasing k = rx*ry; a first depositor "
           "who donates to inflate the share price",
    "silent-transfer": "credit issued for more than the token actually moved "
                       "(silent no-op, or fee-on-transfer under-credit); a transfer to "
                       "address(0) burns; a self-transfer that mints; a transfer to address(this) "
                       "that parks tokens; an approve to address(this) that grants a "
                       "self-allowance; a transferFrom from address(0) that mints; an approve to "
                       "address(0)",
    "governance": "flash-loaned voting power against a live (un-snapshotted) balance; a "
                  "passed proposal with no executed flag (re-execution); a proposal "
                  "that executes with no timelock delay; a proposal with an unset ETA "
                  "that executes; a proposal with a zero voting period; a proposal with a zero "
                  "quorum; a proposal with an unset executor; a proposal with an unset proposer; "
                  "a vote with no weight; an execute with a stale ETA",
    "griefing": "one actor's state blocks a shared critical path; an unbounded loop "
                "that runs out of gas",
    "reward": "reward claimed without a stake-time debt checkpoint; a claim that never "
              "zeroes the accrued amount (double payout); an unstake without a prior "
              "stake; a claim with no stake; a zero-amount unstake that pays out; a zero-amount "
              "stake that accrues rewards; a claim to address(0); a withdraw to address(0)",
    "storage-collision": "implementation logic overwriting a reserved proxy slot; two "
                         "facets sharing a storage slot",
    "decimals": "amounts scaled by a hard-coded (wrong) decimals value; an oracle "
                "exponent that is not the assumed decimals; a derived price that divides "
                "two feeds without normalising decimals",
    "mcp-cors": "a protected resource reflecting Origin with allow-credentials",
    "mcp-audience": "a token verifier that checks signature but not audience/tenant",
    "mcp-consent": "an OAuth code exchanged by a client the user did not consent to",
    "mcp-tenant": "a tool that trusts the requested tenant instead of the token claim",
    "mcp-scope": "a tool that honours the OAuth scope but not the source permission",
    "stake-rate-gap": "a share claim credited at the rate the protocol last stored while "
                      "a flash loan moves the live rate, so the depositor buys the claim "
                      "at the stale price and the existing holders absorb the difference "
                      "(the hyUSD / Hylo shape); the share price falls and the stale "
                      "credit is recorded",
    "valuation-inconsistency": "a pool credits a claim at one valuation of the asset "
                               "and pays it out at another, so a round trip returns more "
                               "of the asset than it brought and the existing holders "
                               "absorb the difference (the Hylo shape); no stale price "
                               "and no market move is required, and the code is correct",
    "mechanism-feedback": "a liquidation values the collateral and executes the sale "
                          "into the pool whose reserves price it, so the mechanism moves "
                          "the price it settles at and liquidates a position the external "
                          "price never made unsafe (the Omnipair shape); the LP is marked "
                          "against a price the mechanism moved",
    "native-yield-mint": "a native-yield module mints supply no reserve asset backs and "
                         "the bridge credits the destination for it, so tokens that never "
                         "existed leave the chain (the ApeChain shape); supply and bridged "
                         "credit are checked against the backing",
    "bridge-remote-credit": "the source mints supply no reserve backs, the bridge "
                            "moves real reserve out with the unbacked burn, and the "
                            "destination pays its own reserve for the credit, so the "
                            "aggregate supply exceeds the aggregate backing (the "
                            "ApeChain shape with the far side modelled)",
    "aa-paymaster-replay": "an ERC-4337 paymaster that validates a user operation "
                           "and pays it again because the nonce is never consumed; "
                           "the general signed-intent replay",
    "eip7702-delegation-drain": "an EIP-7702 delegation that gives a contract code "
                                "execution in the EOA's context, so the delegate "
                                "spends the balance with no per-transaction consent",
    "transient-guard-reentry": "a reentrancy guard in transient storage released "
                               "before the external call returns, so the callback "
                               "re-enters and withdraws again",
    "sequencer-stale-price": "an L2 lending market that reads a price with no "
                             "sequencer uptime feed and liquidates on a value from "
                             "before the downtime",
    "tick-range-manipulation": "a consumer that values collateral at a concentrated-"
                               "liquidity spot a single swap moves",
    "bridge-message-spoof": "a destination verifier that credits a message it never "
                            "proved: no source-chain binding, a zero root accepted",
    "settlement": "a deposit or egress settled more than once across two settlement "
                  "paths; a refund replayed with no idempotency check; a release to a "
                  "non-beneficiary; a zero bid that wins the auction",
    "threshold": "a vault action authorised by fewer distinct key shares than the threshold; "
                 "a signature from a non-owner counted toward the quorum",
    "randomness": "a lottery whose outcome is a block value the attacker can bias",
    "pq-rotation": "a signature minted before a key rotation and replayed after it, "
                   "because the verifier never binds the signature to the epoch it "
                   "was made in",
    "pq-legacy-claim": "a legacy key registering a PQ key for an identity with no "
                       "proof of possession, so an attacker binds their own key and "
                       "authenticates as the victim today",
    "pq-verifier-domain": "a verifier that checks the signature but not its domain "
                          "or algorithm, so a signature minted for one context "
                          "verifies in another",
    "forced-balance": "a vault that uses address(this).balance as total assets, so a "
                      "selfdestruct send inflates the share price",
    "gas-griefing-63-64": "a call that forwards all its gas to an untrusted callee "
                          "and still has cleanup to run, which EIP-150 leaves 1/64 "
                          "of the gas to",
    "rate-limit-bypass": "a bridge that caps each transaction but not the "
                         "cumulative total inside a window",
    "selector-clash": "a proxy function that shares a 4-byte selector with an "
                      "implementation function, shadowing it",
    "multicall-msgvalue-reuse": "a router whose multicall delegatecalls every entry "
                                "in the caller's context, so each sub-call sees the "
                                "full msg.value and one payment is credited repeatedly",
    "permit-griefing": "a permit-and-act transaction that reverts once a front-runner "
                       "has consumed the public permit nonce, so the victim's action "
                       "never happens",
    "memory-offset-overwrite": "a router that writes at a caller-chosen memory "
                               "offset with only a lower bound, so a wrapping offset "
                               "rewrites the free memory pointer and the next "
                               "allocation overwrites the call it already validated",
    "bridge-fill-replay": "a bridge spoke that pays a relay without marking it filled, "
                          "so the same relay is paid twice and the second payout is "
                          "backed by no deposit, leaving other relays unpayable",
    "liability-drain": "a withdraw()/sweep() that pays out the whole balance while a "
                       "distinct party's accrued fees are still owed, draining funds the "
                       "treasury could never sweep",
    "fabricated-collateral": "collateral credited without the asset actually arriving "
                             "(a phantom / attested / IOU asset, or a deposit whose "
                             "transfer moved nothing), so an account borrows real cash "
                             "against a position the market never held and its real "
                             "cash goes negative -- the Drift (April 2026) "
                             "fabricated-collateral shape; distinct from oracle "
                             "manipulation (the price is honest) and from "
                             "double-counted collateral (it never existed)",
    "ledger-desync": "the same quantity kept twice -- an aggregate total and a "
                     "per-account ledger -- where one path updates one and not the "
                     "other without reverting, so the aggregate and the sum of the "
                     "ledger diverge; a rate derived from the understated aggregate "
                     "then explodes and the inflated claim is accepted as collateral "
                     "-- the EVAA Main Pool (December 2026) shape, where a failed "
                     "deposit's asymmetric rollback and a swallowed 'update rejected' "
                     "let 100 tsTON become ~2.2M tsTON of collateral and ~$1.21M was "
                     "borrowed out",
    "credit-loop": "the credit ledger accepts an inbound event the protocol itself "
                   "can emit, so the protocol's own payout manufactures the deposit "
                   "that justifies the next payout and its own balance is drained "
                   "with no money moving; the same transfer re-credited (no "
                   "idempotency key) and a credit attributed to an account that never "
                   "funded it reach the same loop -- the Relay (January 2027) shape, "
                   "~40 round trips and ~1,253 ETH paid against deposits nothing "
                   "backed",
    "wash-trade-reward": "a reward paid on gross trading volume with no cost, so a "
                         "wash trade (net-zero exposure) farms a reward that no real "
                         "economic activity backs; the reward exceeds the fees paid -- "
                         "the Drift (April 2026) artificial-trading shape",
}

#: Categories whose executable model is an **authorization-logic** model and whose
#: live behaviour needs a real tenant, token or consent grant. They are modelled
#: (the engine can break the logic), but live validation is not claimed; the
#: caveat travels with the coverage record.
LIVE_VALIDATION: dict[str, str] = {
    "mcp-cross-tenant-disclosure": (
        "modelled at the tenant-parameter vs token-claim level; a live tenant and a "
        "real token are not contacted"
    ),
    "mcp-scope-overreach": (
        "modelled at the scope vs source-of-truth-permission level; live Atlassian "
        "permission data is not contacted"
    ),
    "mcp-consent-bypass": (
        "modelled at the authorization-code client/redirect binding level; a live "
        "authorization server is not contacted"
    ),
}

#: Categories that deliberately have **no** executable model, with the reason. The
#: slot is explicit so a future category is a recorded decision, never a silent
#: omission. A test asserts every category is either MODELLED or listed here.
PROSE_ONLY: dict[str, str] = {}


class Coverage(str, Enum):
    MODELLED = "modelled"          # a vulnerable/guarded pair exists
    UNMODELLED = "unmodelled"      # no pair -- a gap every search is blind to
    PROSE_ONLY = "prose-only"      # deliberately described, not executed


@dataclass
class CategoryCoverage:
    category: str
    coverage: Coverage
    kind: str = ""
    targets: list[str] = field(default_factory=list)      # registered target names
    representative: str = ""                              # what the model demonstrates
    reason: str = ""                                      # why, when not modelled

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "coverage": self.coverage.value,
            "kind": self.kind,
            "targets": list(self.targets),
            "representative": self.representative,
            "reason": self.reason,
        }


def _targets_of_kind(kind: str) -> list[str]:
    return [s.name for s in TARGET_SPECS if s.kind == kind]


def _coverage_for(category: str) -> CategoryCoverage:
    if category in PROSE_ONLY:
        return CategoryCoverage(
            category=category, coverage=Coverage.PROSE_ONLY,
            reason=PROSE_ONLY[category],
        )
    kind = CATEGORY_KIND.get(category, "")
    targets = _targets_of_kind(kind) if kind else []
    has_pair = any(not s.guarded for s in TARGET_SPECS if s.kind == kind) and \
        any(s.guarded for s in TARGET_SPECS if s.kind == kind)
    if kind and has_pair:
        extras = [k for k in CATEGORY_EXTRA_KINDS.get(category, ())
                  if any(not s.guarded for s in TARGET_SPECS if s.kind == k)
                  and any(s.guarded for s in TARGET_SPECS if s.kind == k)]
        for extra in extras:
            targets = targets + _targets_of_kind(extra)
        # A kind with no note must not leave a dangling "also ;" in the ledger.
        notes = [KIND_NOTE.get(kind, "")] + [KIND_NOTE.get(extra, "") for extra in extras]
        representative = "; also ".join(note for note in notes if note)
        return CategoryCoverage(
            category=category, coverage=Coverage.MODELLED, kind=kind,
            targets=targets, representative=representative,
            reason=LIVE_VALIDATION.get(category, ""),
        )
    return CategoryCoverage(
        category=category, coverage=Coverage.UNMODELLED, kind=kind, targets=targets,
        reason=(
            f"no vulnerable/guarded model of kind '{kind}' is registered"
            if kind else "no executable model is declared for this category"
        ),
    )


def coverage_report() -> list[CategoryCoverage]:
    """One :class:`CategoryCoverage` per objective category, sorted by category."""
    return [_coverage_for(c) for c in available_categories()]


def unmodelled_categories() -> list[str]:
    """Categories every search is blind to (no executable model)."""
    return [c.category for c in coverage_report()
            if c.coverage is Coverage.UNMODELLED]


def modelled_categories() -> list[str]:
    return [c.category for c in coverage_report()
            if c.coverage is Coverage.MODELLED]


def coverage_summary() -> dict:
    report = coverage_report()
    modelled = [c for c in report if c.coverage is Coverage.MODELLED]
    prose = [c for c in report if c.coverage is Coverage.PROSE_ONLY]
    unmodelled = [c for c in report if c.coverage is Coverage.UNMODELLED]
    return {
        "categories": len(report),
        "modelled": len(modelled),
        "prose_only": len(prose),
        "unmodelled": len(unmodelled),
        "unmodelled_categories": [c.category for c in unmodelled],
        "prose_only_categories": [c.category for c in prose],
        "live_validation": dict(LIVE_VALIDATION),
        # Honest framing: the ledger proves *class coverage* (an executable model
        # exists), never that the class is exhausted.
        "note": (
            "each modelled category has at least one executable vulnerable/guarded "
            "pair -- a representative the engine can break, not exhaustive coverage "
            "of the class"
        ),
    }
