"""A catalog of ways to manipulate a protocol into releasing value.

Each primitive is a *mechanism*, not a class label: the concrete thing an
unprivileged actor does to make the code do what it was not meant to. This is a
lead source, never a finding. Every primitive names the probe that would prove
it and the limitation that keeps it honest.

The catalog is deliberately about *how*, not *what*: "make the claim marker lag
the transfer" is a mechanism; "double claim" is only its name. A hypothesis
built from a primitive still has to be matched to the target's own surface and
run before it means anything.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..mindset import LEVERS, OUTCOMES

#: The mechanism families. A chain usually starts in ``market`` (borrow power),
#: moves through ``accounting`` or ``authorization`` (change what the code
#: believes), and ends in ``fund_release`` (take the value out).
FAMILIES: tuple[str, ...] = (
    "fund_release",
    "accounting",
    "authorization",
    "market",
    "state_machine",
)


@dataclass(frozen=True)
class ManipulationPrimitive:
    """One concrete way to make a protocol release value or mis-account."""

    id: str
    name: str
    family: str
    #: How it works, in one sentence. This is the part that travels.
    mechanism: str
    #: What the attacker gains if it is real.
    impact: str
    #: One of ``mindset.OUTCOMES``.
    outcome: str
    #: A subset of ``mindset.LEVERS``.
    levers: tuple[str, ...]
    #: What must be true in the target for the mechanism to apply.
    preconditions: tuple[str, ...]
    #: Substrings to look for in function names, bodies, modifiers and state.
    signals: tuple[str, ...]
    #: The distinctive subset of ``signals``; a lead needs at least one of these,
    #: so a generic word ("transfer", "owner") never carries a match on its own.
    required_any: tuple[str, ...]
    #: The concrete, bounded test that would prove or disprove it.
    probe: str
    #: What must be captured if the probe fires.
    evidence: str
    #: The honest limit: what this primitive cannot see or does not claim.
    limitations: str
    #: A second group that must also match when non-empty (a conjunction), e.g.
    #: an external call *and* a value-out path.
    context_any: tuple[str, ...] = ()
    #: Signals that defeat the primitive when present (e.g. SafeERC20).
    absent_any: tuple[str, ...] = ()
    references: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "family": self.family,
            "mechanism": self.mechanism,
            "impact": self.impact,
            "outcome": self.outcome,
            "levers": list(self.levers),
            "preconditions": list(self.preconditions),
            "signals": list(self.signals),
            "required_any": list(self.required_any),
            "context_any": list(self.context_any),
            "absent_any": list(self.absent_any),
            "probe": self.probe,
            "evidence": self.evidence,
            "limitations": self.limitations,
            "references": list(self.references),
        }


_RECEIVE = OUTCOMES[0]
_BYPASS = OUTCOMES[1]
_ABSORB = OUTCOMES[2]

CATALOG: tuple[ManipulationPrimitive, ...] = (
    ManipulationPrimitive(
        id="fabricated-collateral",
        name="Fabricated collateral",
        family="accounting",
        mechanism="An account's collateral is credited without the asset actually "
                  "arriving (a phantom / attested / IOU deposit, or a deposit whose "
                  "transfer moved nothing), so the account borrows real value against "
                  "a position the market never received.",
        impact="Borrow real assets against collateral that does not exist; the "
               "market is left with unbacked debt.",
        outcome=_RECEIVE,
        levers=("transaction sequence", "account state"),
        preconditions=("a collateral-credit path",
                       "a borrow that reads that collateral"),
        signals=("collateral", "deposit", "borrow", "credit", "attestation", "iou",
                 "voucher", "ltv"),
        required_any=("collateral", "attestation", "iou"),
        context_any=("borrow", "credit", "deposit"),
        probe="Credit collateral with an asset the market does not hold (a phantom / "
              "IOU deposit, or a transfer that moves nothing), then borrow against it; "
              "check the market's real backing.",
        evidence="the collateral credited versus the funds actually received, and the "
                 "borrow drawn",
        limitations="The off-chain attestation or admin path that feeds phantom "
                    "collateral is not modelled; the probe must run on the real market.",
        references=("Drift, 2026", "fabricated collateral"),
    ),
    ManipulationPrimitive(
        id="wash-trade-reward",
        name="Wash-trade reward farming",
        family="accounting",
        mechanism="A reward accrues on gross volume with no cost, so a wash trade (a "
                  "round trip with net-zero exposure) inflates the metric and claims a "
                  "reward no real activity backs.",
        impact="Claim rewards funded by the program with no genuine economic activity; "
               "drain the reward pool.",
        outcome=_RECEIVE,
        levers=("transaction sequence", "timing"),
        preconditions=("a volume-based reward", "no fee or cost tied to volume"),
        signals=("volume", "reward", "rebate", "trade", "claim", "fee", "feerate"),
        required_any=("volume", "rebate", "reward"),
        context_any=("trade", "claim"),
        probe="Wash-trade a round trip (buy then sell the same size) to inflate the "
              "reward metric, then claim; compare the reward to the fees paid.",
        evidence="the reward claimed versus the fees paid and the net exposure",
        limitations="A deployment's exact volume formula is not modelled; the probe "
                    "must run on the real program.",
        references=("Drift, 2026", "artificial trading"),
    ),
    # ------------------------------------------------------------------ #
    # fund_release: make a value-out path give more than it should
    # ------------------------------------------------------------------ #
    ManipulationPrimitive(
        id="double-claim",
        name="Double claim",
        family="fund_release",
        mechanism="Claim or redeem twice for one entitlement because the "
                  "claimed marker is written after the transfer, keyed wrong, or "
                  "cleared on a path the attacker can re-enter.",
        impact="Receive a second payout for an entitlement already consumed.",
        outcome=_RECEIVE,
        levers=("transaction sequence", "account state"),
        preconditions=("a claim/redeem path", "a per-user or per-id marker"),
        signals=("claim", "redeem", "hasclaimed", "claimed", "entitlement",
                 "withdraw"),
        required_any=("claim", "redeem", "hasclaimed", "claimed", "entitlement"),
        probe="Call the claim twice in one transaction/sequence; the second call "
              "must revert or the balance must not double.",
        evidence="the two call traces, the marker read/write order, and the "
                 "before/after balance of the attacker and the protocol",
        limitations="A correct checks-effects-interactions order or a consumed "
                    "nonce defeats it; the probe must run to tell.",
        references=("SWC-107", "ConsenSys smart-contract best practices"),
    ),
    ManipulationPrimitive(
        id="reentrancy",
        name="Reentrancy before the debit",
        family="fund_release",
        mechanism="Re-enter the withdraw/claim path from a callback before the "
                  "balance or entitlement is debited, so the same balance is "
                  "spent twice.",
        impact="Drain more than the attacker's balance.",
        outcome=_RECEIVE,
        levers=("transaction sequence", "inputs"),
        preconditions=("an external call before a state write", "no reentrancy guard"),
        signals=("call{value", ".call{", ".call(", "transfer(", "transferfrom(",
                 "send(", "nonreentrant", "withdraw", "claim", "redeem"),
        required_any=("call{value", ".call{", ".call(", "transfer(", "transferfrom(",
                      "send("),
        context_any=("withdraw", "claim", "redeem"),
        probe="Deploy a receiver whose fallback re-enters the same function; "
              "compare the drained amount with the honest single call.",
        evidence="the reentrant trace, the write-after-call ordering, and the "
                 "protocol balance delta",
        limitations="A `nonReentrant` guard or a checks-effects-interactions "
                    "order blocks it; cross-function and read-only reentrancy "
                    "need their own probes.",
        references=("SWC-107", "EIP-1153 (transient storage guards)"),
    ),
    ManipulationPrimitive(
        id="callback-reorder",
        name="Callback reorders accounting",
        family="fund_release",
        mechanism="A token or recipient hook (ERC-721/1155 receiver, ERC-777 "
                  "tokensReceived, a custom hook) runs before the protocol "
                  "commits the accounting, so the hook sees stale state.",
        impact="Mint, redeem, or claim against state that is about to change.",
        outcome=_RECEIVE,
        levers=("transaction sequence", "inputs"),
        preconditions=("a receiver/hook callback", "accounting written after it"),
        signals=("onerc721received", "onerc1155received", "tokensreceived", "hook",
                 "callback", "transferfrom("),
        required_any=("onerc721received", "onerc1155received", "tokensreceived",
                      "hook", "callback"),
        probe="Use a receiver that re-enters or reads the protocol inside the "
              "hook; check whether the stale state is exploitable.",
        evidence="the hook trace, the state the hook observed, and the state "
                 "after the outer call",
        limitations="A plain ERC-20 with no hook is not this primitive; a "
                    "pull-over-push design removes the callback.",
        references=("ERC-721 receiver", "ERC-777 tokensReceived"),
    ),
    ManipulationPrimitive(
        id="signature-replay",
        name="Signature replay",
        family="fund_release",
        mechanism="A signed authorization is accepted more than once because no "
                  "nonce is consumed, the nonce is not bound to the signer, or "
                  "the domain/chain id is missing.",
        impact="Repeat a permit/withdraw/claim authorization.",
        outcome=_RECEIVE,
        levers=("inputs", "transaction sequence"),
        preconditions=("an ecrecover/permit path", "a signature the protocol trusts"),
        signals=("permit", "ecrecover", "signature", "nonce", "domain_separator",
                 "chainid"),
        required_any=("permit", "ecrecover", "domain_separator", "nonce"),
        probe="Submit the same signature twice (and on a second chain id); the "
              "second use must revert.",
        evidence="the two submissions, the nonce/domain reads, and the resulting "
                 "allowance or withdrawal",
        limitations="EIP-2612 with a consumed nonce and a chain-bound domain "
                    "defeats it; a relayer-only path changes the actor.",
        references=("EIP-2612", "EIP-712", "SWC-121"),
    ),
    ManipulationPrimitive(
        id="permit-frontrun",
        name="Permit front-run",
        family="fund_release",
        mechanism="A pending `permit` is observed and its signature is used by "
                  "the attacker first, or a permit path lets the attacker set an "
                  "allowance the victim did not intend.",
        impact="Spend an allowance the victim meant for someone else.",
        outcome=_RECEIVE,
        levers=("timing", "inputs"),
        preconditions=("a permit path", "a mempool the attacker can watch"),
        signals=("permit", "approve", "allowance", "deadline"),
        required_any=("permit",),
        probe="Front-run a permit with the same signature; check who receives "
              "the allowance and whether a nonce binds it.",
        evidence="the ordering, the recovered signer, and the allowance delta",
        limitations="A private-mempool or atomic permit+action removes the "
                    "window; the probe needs a real ordering model.",
        references=("EIP-2612",),
    ),
    ManipulationPrimitive(
        id="allowance-reuse",
        name="Allowance reuse / not decremented",
        family="fund_release",
        mechanism="A `transferFrom` path does not decrement the allowance (or "
                  "decrements it after the transfer), so the same allowance is "
                  "spent repeatedly.",
        impact="Spend one approval many times.",
        outcome=_RECEIVE,
        levers=("transaction sequence", "inputs"),
        preconditions=("an allowance-gated transferFrom",),
        signals=("allowance", "transferfrom", "approve"),
        required_any=("allowance",),
        context_any=("transferfrom(", "approve"),
        probe="Spend the allowance twice; the second spend must revert unless "
              "the spender re-approved.",
        evidence="the allowance before/after each spend and the token balance delta",
        limitations="An infinite-allowance convention is intentional, not a bug; "
                    "the probe must distinguish the two.",
        references=("ERC-20",),
    ),
    ManipulationPrimitive(
        id="fake-token-return",
        name="Ignored / fake transfer return",
        family="fund_release",
        mechanism="A token returns `false` or no data and the protocol does not "
                  "check it, so a failed transfer is recorded as paid.",
        impact="Credit a deposit or settle a withdrawal that never moved value.",
        outcome=_RECEIVE,
        levers=("inputs",),
        preconditions=("a raw transfer/transferFrom", "no SafeERC20 or return check"),
        signals=("transfer(", "transferfrom(", "safeerc20", "safetransfer"),
        required_any=("transfer(", "transferfrom("),
        absent_any=("safeerc20", "safetransfer"),
        probe="Use a token that returns false / reverts / returns nothing; check "
              "whether the protocol still credits the amount.",
        evidence="the token behaviour, the unchecked return, and the credited state",
        limitations="SafeERC20 or an explicit return check defeats it; a token "
                    "that reverts is a different (DoS) outcome.",
        references=("ERC-20 return-value ambiguity", "SafeERC20"),
    ),
    ManipulationPrimitive(
        id="fee-on-transfer",
        name="Fee-on-transfer under-credit",
        family="fund_release",
        mechanism="The protocol credits the requested amount while the token "
                  "delivers less (a transfer fee), so the protocol's accounting "
                  "exceeds its real balance.",
        impact="Withdraw more than was actually deposited.",
        outcome=_RECEIVE,
        levers=("inputs",),
        preconditions=("a fee-on-transfer token", "credit by requested amount"),
        signals=("transferfrom(", "balanceof(", "amount"),
        required_any=("transferfrom(",),
        context_any=("balanceof(", "amount"),
        probe="Deposit with a token that takes a fee; compare the credited "
              "amount with the received amount.",
        evidence="the requested amount, the received amount, and the credited state",
        limitations="A balance-delta accounting defeats it; the token must "
                    "actually charge a fee.",
        references=("fee-on-transfer token accounting",),
    ),
    ManipulationPrimitive(
        id="rebasing-token",
        name="Rebasing balance desync",
        family="fund_release",
        mechanism="A rebasing token changes balances without a transfer, so a "
                  "cached balance or share price is stale.",
        impact="Redeem against a balance that no longer exists, or capture a rebase.",
        outcome=_RECEIVE,
        levers=("timing", "market conditions"),
        preconditions=("a rebasing token", "a cached balance/share price"),
        signals=("balanceof(", "shares", "rebasing", "totalassets"),
        required_any=("shares", "rebasing"),
        probe="Move the rebase and check whether the protocol's cached value "
              "diverges from the token's real balance.",
        evidence="the cached value, the real balance, and the redeem delta",
        limitations="A per-share accounting that reads the token live defeats it.",
        references=("rebasing token accounting",),
    ),
    ManipulationPrimitive(
        id="decimals-mismatch",
        name="Decimals mismatch",
        family="fund_release",
        mechanism="Two tokens with different decimals are treated as 1:1, so a "
                  "6-decimal token is credited as if it were 18-decimal.",
        impact="Mint or borrow against a 10^12 over-credit.",
        outcome=_RECEIVE,
        levers=("inputs",),
        preconditions=("two tokens", "a hardcoded 1e18 or a missing scale"),
        signals=("decimals", "1e18", "1e6", "scale", "price"),
        required_any=("decimals", "1e18", "1e6", "scale"),
        probe="Use a 6-decimal and an 18-decimal token in the same path; compare "
              "the credited value with the real value.",
        evidence="both decimals, the conversion, and the credited state",
        limitations="A correct `10**decimals()` scale defeats it; a single-asset "
                    "protocol has no mismatch.",
        references=("ERC-20 decimals",),
    ),
    ManipulationPrimitive(
        id="donation-inflation",
        name="Donation / share-price inflation",
        family="fund_release",
        mechanism="An attacker donates assets directly to inflate the share "
                  "price, so a later depositor mints zero (or fewer) shares and "
                  "the attacker redeems the donation.",
        impact="Capture a later depositor's deposit.",
        outcome=_ABSORB,
        levers=("transaction sequence", "market conditions"),
        preconditions=("a share/asset vault", "a balance-based share price"),
        signals=("deposit", "mint", "totalassets", "totalsupply", "previewdeposit",
                 "converttoshares"),
        required_any=("totalassets", "previewdeposit", "converttoshares"),
        context_any=("deposit", "mint"),
        probe="Mint 1 wei, donate a large amount, then deposit 1 wei from a "
              "second actor; check the shares minted.",
        evidence="the share price before/after the donation and the victim's "
                 "minted shares",
        limitations="Virtual shares/assets or a minimum-liquidity lock defeats "
                    "it; the probe must run on the real vault.",
        references=("ERC-4626 inflation attack", "EIP-4626"),
    ),
    ManipulationPrimitive(
        id="first-depositor",
        name="First-depositor capture",
        family="fund_release",
        mechanism="The first depositor mints the smallest unit and donates, so "
                  "the next depositor rounds to zero shares.",
        impact="Take the next depositor's principal.",
        outcome=_ABSORB,
        levers=("transaction sequence",),
        preconditions=("an empty vault", "a rounding-down share calculation"),
        signals=("deposit", "mint", "shares", "totalsupply"),
        required_any=("shares",),
        context_any=("deposit", "mint"),
        probe="Be the first depositor, donate, then have a second actor deposit "
              "one unit; check their shares.",
        evidence="the first deposit, the donation, and the second actor's shares",
        limitations="A dead-shares / minimum-liquidity design defeats it.",
        references=("ERC-4626", "first-depositor attack"),
    ),
    ManipulationPrimitive(
        id="rounding-direction",
        name="Rounding in the attacker's favour",
        family="fund_release",
        mechanism="A division rounds the wrong way for one side, so repeated "
                  "small operations accumulate value to the attacker.",
        impact="Accumulate dust/value over many operations.",
        outcome=_RECEIVE,
        levers=("inputs", "transaction sequence"),
        preconditions=("integer division", "a value path"),
        signals=("/", "muldiv", "preview", "converttoshares", "convertoassets"),
        required_any=("muldiv", "preview", "converttoshares", "convertoassets"),
        probe="Run many minimum-size operations; measure the attacker's net "
              "value against the protocol's.",
        evidence="the per-operation deltas and the cumulative attacker profit",
        limitations="A correct rounding direction plus a minimum size defeats it.",
        references=("integer division rounding",),
    ),
    # ------------------------------------------------------------------ #
    # accounting: change what the code believes
    # ------------------------------------------------------------------ #
    ManipulationPrimitive(
        id="share-asset-desync",
        name="Share/asset desync",
        family="accounting",
        mechanism="Shares and assets diverge (fees, interest, direct transfers, "
                  "a rebase), so one side of the conversion is stale.",
        impact="Redeem more assets than the shares represent.",
        outcome=_RECEIVE,
        levers=("transaction sequence", "market conditions"),
        preconditions=("a share/asset conversion", "an external balance change"),
        signals=("totalsupply", "totalassets", "converttoshares", "convertoassets",
                 "exchange_rate"),
        required_any=("totalassets", "converttoshares", "convertoassets",
                      "exchange_rate"),
        probe="Change one side without the other (donate, accrue, transfer) and "
              "redeem; compare assets out with shares in.",
        evidence="the two sides before/after and the redemption",
        limitations="A live conversion that reads both sides defeats it.",
        references=("ERC-4626",),
    ),
    ManipulationPrimitive(
        id="interest-rounding",
        name="Interest / debt rounding",
        family="accounting",
        mechanism="Interest or debt accrual rounds down to zero (or up against "
                  "the user), so debt can be made to disappear or explode.",
        impact="Erase debt or force another user's debt up.",
        outcome=_ABSORB,
        levers=("inputs", "timing"),
        preconditions=("an accrual path", "integer rounding"),
        signals=("accrue", "interest", "debt", "rate", "borrow", "repay"),
        required_any=("accrue", "interest", "debt"),
        probe="Borrow the minimum, wait one block, repay; check the debt delta "
              "and who absorbs the rounding.",
        evidence="the accrual inputs, the rounded debt, and the residual",
        limitations="A high-precision index defeats it; the probe must use the "
                    "real time step.",
        references=("interest accrual rounding",),
    ),
    ManipulationPrimitive(
        id="queue-window",
        name="Queue / window gaming",
        family="accounting",
        mechanism="A withdrawal queue or time window can be entered or claimed "
                  "outside the intended state (after finalisation, while paused, "
                  "or against a stale exchange rate).",
        impact="Withdraw at a better rate or claim twice.",
        outcome=_RECEIVE,
        levers=("timing", "transaction sequence"),
        preconditions=("a queue/window", "a rate fixed at request time"),
        signals=("queue", "requestwithdraw", "finalize", "claim", "window",
                 "exchange_rate"),
        required_any=("queue", "requestwithdraw", "finalize", "window"),
        probe="Request, let the rate move, then claim; check which rate is paid.",
        evidence="the request rate, the claim rate, and the paid amount",
        limitations="A claim-time rate defeats it; a paused queue is a "
                    "different (availability) outcome.",
        references=("withdrawal queue design",),
    ),
    ManipulationPrimitive(
        id="paused-bypass",
        name="Paused-path bypass",
        family="accounting",
        mechanism="A pause guard covers some entry points but not all, so value "
                  "can still move while the protocol believes it is frozen.",
        impact="Move value during an emergency pause.",
        outcome=_BYPASS,
        levers=("transaction sequence",),
        preconditions=("a pause mechanism", "an unguarded sibling path"),
        signals=("whennotpaused", "paused", "pause", "mint", "deposit", "withdraw"),
        required_any=("whennotpaused", "paused"),
        probe="Pause, then call every value path; any that still moves value is "
              "the bypass.",
        evidence="the pause state and the path that still executed",
        limitations="A global modifier on every path defeats it.",
        references=("Pausable",),
    ),
    ManipulationPrimitive(
        id="storage-collision",
        name="Proxy storage collision",
        family="accounting",
        mechanism="An upgradeable proxy and its implementation disagree on the "
                  "storage layout, so an upgrade overwrites a critical slot.",
        impact="Overwrite an owner/balance slot and take the protocol.",
        outcome=_BYPASS,
        levers=("account state",),
        preconditions=("a proxy/upgrade path", "a hand-managed layout"),
        signals=("delegatecall", "implementation", "__gap", "upgrade", "proxy"),
        required_any=("delegatecall", "implementation", "upgrade", "__gap"),
        probe="Diff the storage layouts of the two implementations; check for a "
              "moved or type-changed slot.",
        evidence="both layouts, the colliding slot, and the post-upgrade value",
        limitations="EIP-1967 slots and a checked layout defeat it; the probe "
                    "needs both implementations.",
        references=("EIP-1967", "SWC-124"),
    ),
    ManipulationPrimitive(
        id="one-shot-init",
        name="Re-initialisable / unguarded init",
        family="accounting",
        mechanism="An initializer can be called twice or by anyone, so the "
                  "attacker sets the owner, the implementation, or a critical "
                  "parameter.",
        impact="Take ownership or redirect the implementation.",
        outcome=_BYPASS,
        levers=("transaction sequence", "account state"),
        preconditions=("an initializer", "no initialised flag or initializer guard"),
        signals=("initialize", "initializer", "reinitializer", "owner", "init"),
        required_any=("initialize", "initializer", "reinitializer"),
        probe="Call the initializer again (and from a second actor); the second "
              "call must revert.",
        evidence="the two calls and the resulting owner/implementation",
        limitations="OpenZeppelin `initializer`/`reinitializer` defeats it.",
        references=("OpenZeppelin Initializable", "SWC-118"),
    ),
    # ------------------------------------------------------------------ #
    # authorization: make the code accept the wrong actor
    # ------------------------------------------------------------------ #
    ManipulationPrimitive(
        id="access-confusion",
        name="Access-control confusion",
        family="authorization",
        mechanism="A privileged write is reachable by the wrong actor: a missing "
                  "modifier, a `tx.origin` check, a public setter, or a role that "
                  "can be self-granted.",
        impact="Set the owner, the fee recipient, or a critical parameter.",
        outcome=_BYPASS,
        levers=("account state", "inputs"),
        preconditions=("a privileged write", "a weak or missing check"),
        signals=("owner", "onlyowner", "tx.origin", "setowner", "admin", "role",
                 "grantrole"),
        required_any=("onlyowner", "tx.origin", "setowner", "grantrole"),
        probe="Call every privileged write from an unprivileged actor; any that "
              "succeeds is the confusion.",
        evidence="the actor, the write, and the changed privilege",
        limitations="A correct `onlyOwner`/role check defeats it; the probe must "
                    "use an actor with no role.",
        references=("SWC-105", "SWC-115"),
    ),
    ManipulationPrimitive(
        id="delegatecall-confusion",
        name="Delegatecall to an attacker target",
        family="authorization",
        mechanism="A `delegatecall` target is attacker-influenced, so the "
                  "attacker's code runs in the protocol's storage context.",
        impact="Execute arbitrary writes as the protocol.",
        outcome=_BYPASS,
        levers=("inputs",),
        preconditions=("a delegatecall", "an attacker-influenced target"),
        signals=("delegatecall", "target", "call(", "implementation"),
        required_any=("delegatecall",),
        probe="Point the delegatecall at a contract that writes the owner slot; "
              "check the protocol's storage.",
        evidence="the target, the calldata, and the written slot",
        limitations="A fixed, trusted implementation defeats it.",
        references=("SWC-112",),
    ),
    ManipulationPrimitive(
        id="signature-domain",
        name="Signature domain confusion",
        family="authorization",
        mechanism="A signature is valid on another chain or contract because the "
                  "domain separator omits the chain id or the verifying address.",
        impact="Reuse a signature across chains/contracts.",
        outcome=_BYPASS,
        levers=("inputs",),
        preconditions=("an ecrecover path", "a domain separator"),
        signals=("ecrecover", "domain_separator", "chainid", "verifyingcontract"),
        required_any=("ecrecover", "domain_separator"),
        probe="Replay the signature on a second chain id / contract; it must "
              "revert.",
        evidence="the domain inputs and the second-chain result",
        limitations="A correct EIP-712 domain defeats it.",
        references=("EIP-712",),
    ),
    ManipulationPrimitive(
        id="role-confusion",
        name="Role self-grant",
        family="authorization",
        mechanism="A role can grant itself another role, or the admin role's "
                  "admin is a role the attacker can reach.",
        impact="Escalate to the privileged role.",
        outcome=_BYPASS,
        levers=("account state",),
        preconditions=("a role system", "a grant path"),
        signals=("grantrole", "hasrole", "role_admin", "admin_role", "role"),
        required_any=("grantrole", "role_admin", "admin_role"),
        probe="From the attacker's role, try to grant the privileged role; the "
              "call must revert.",
        evidence="the grant path and the resulting role set",
        limitations="A correct role-admin hierarchy defeats it.",
        references=("OpenZeppelin AccessControl",),
    ),
    # ------------------------------------------------------------------ #
    # market: create the conditions
    # ------------------------------------------------------------------ #
    ManipulationPrimitive(
        id="oracle-manipulation",
        name="Oracle / spot-price manipulation",
        family="market",
        mechanism="A price is read from a spot pool the attacker can move in the "
                  "same transaction (or a stale/round-incomplete feed), so the "
                  "protocol values collateral or debt at a chosen price.",
        impact="Borrow or liquidate at a price the attacker set.",
        outcome=_RECEIVE,
        levers=("market conditions", "timing"),
        preconditions=("a manipulable price source", "a value path that trusts it"),
        signals=("getreserves", "slot0", "price", "oracle", "latestrounddata",
                 "twap", "observe"),
        required_any=("getreserves", "slot0", "oracle", "latestrounddata", "twap"),
        probe="Move the pool price in one transaction, then borrow/liquidate; "
              "check the value the protocol used.",
        evidence="the price before/after and the value the protocol accepted",
        limitations="A TWAP/Chainlink feed with sane bounds defeats it; the "
                    "probe needs the real pool.",
        references=("TWAP oracle design", "Chainlink feed best practices"),
    ),
    ManipulationPrimitive(
        id="flash-loan",
        name="Flash-loan capital",
        family="market",
        mechanism="Unbounded capital is available in one transaction, so an "
                  "attack that needs a large position no longer needs the "
                  "attacker's own funds.",
        impact="Fund an otherwise capital-bound attack.",
        outcome=_RECEIVE,
        levers=("market conditions", "transaction sequence"),
        preconditions=("a flash-loan/flash-swap source", "a profitable path"),
        signals=("flashloan", "flashswap", "borrow", "swap", "callback"),
        required_any=("flashloan", "flashswap"),
        probe="Borrow the maximum, run the candidate attack, repay in the same "
              "transaction; check net profit.",
        evidence="the borrowed amount, the attack steps, and the repayment",
        limitations="It is an enabler, not an exploit; it needs a target that "
                    "misprices or mis-accounts.",
        references=("flash-loan attack pattern",),
    ),
    ManipulationPrimitive(
        id="sandwich",
        name="Sandwich / ordering attack",
        family="market",
        mechanism="The attacker front-runs a swap and back-runs it, moving the "
                  "price against the victim and taking the difference.",
        impact="Extract the victim's slippage.",
        outcome=_ABSORB,
        levers=("timing", "market conditions"),
        preconditions=("a swap with slippage", "a mempool the attacker can order"),
        signals=("swap", "amountoutmin", "deadline", "slippage", "router"),
        required_any=("amountoutmin", "slippage"),
        probe="Model front-run + victim + back-run against the real reserves; "
              "price the net of gas and fees.",
        evidence="the reserve moves, the victim's min-out, and the net profit",
        limitations="Private order flow and tight slippage defeat it; the value "
                    "engine must price it net of gas.",
        references=("MEV sandwich",),
    ),
    ManipulationPrimitive(
        id="liquidation-window",
        name="Liquidation window / threshold",
        family="market",
        mechanism="A position can be pushed just under the health threshold (or "
                  "liquidated in a window that favours the attacker), so the "
                  "attacker liquidates at a discount.",
        impact="Seize collateral below its value.",
        outcome=_ABSORB,
        levers=("timing", "market conditions"),
        preconditions=("a liquidation path", "a health factor"),
        signals=("liquidate", "health", "closefactor", "collateral", "debt"),
        required_any=("liquidate", "health", "closefactor"),
        probe="Push the price/health just below the threshold and liquidate; "
              "compare the seized collateral with the repaid debt.",
        evidence="the health before/after and the seizure value",
        limitations="A bonus cap and a healthy buffer defeat it.",
        references=("lending liquidation design",),
    ),
    ManipulationPrimitive(
        id="governance-flashloan",
        name="Governance flash-loan",
        family="market",
        mechanism="Voting power is measured by a spot balance, so borrowed votes "
                  "pass a proposal and are returned in the same transaction.",
        impact="Pass a malicious proposal.",
        outcome=_BYPASS,
        levers=("market conditions", "transaction sequence"),
        preconditions=("a vote counted on a spot balance", "no snapshot"),
        signals=("vote", "delegate", "balanceof", "snapshot", "proposal"),
        required_any=("vote", "delegate", "proposal"),
        probe="Borrow votes, propose/vote, return them; check whether the vote "
              "counted.",
        evidence="the borrowed votes and the recorded tally",
        limitations="A snapshot/escrow design defeats it.",
        references=("governance flash-loan",),
    ),
    # ------------------------------------------------------------------ #
    # state_machine: choose the order or the moment
    # ------------------------------------------------------------------ #
    ManipulationPrimitive(
        id="order-dependence",
        name="Unenforced operation order",
        family="state_machine",
        mechanism="The protocol assumes an operation order it does not enforce, "
                  "so a different order reaches a state the author did not model.",
        impact="Reach an inconsistent state and take value.",
        outcome=_BYPASS,
        levers=("transaction sequence",),
        preconditions=("a multi-step flow", "a state flag"),
        signals=("state", "step", "require", "phase", "status"),
        required_any=("phase", "status", "step"),
        probe="Run the flow's operations in every order; any that reaches an "
              "unintended state is the gap.",
        evidence="the order, the state reached, and the value moved",
        limitations="A strict state machine defeats it.",
        references=("state-machine design",),
    ),
    ManipulationPrimitive(
        id="timestamp-dependence",
        name="Timestamp / deadline dependence",
        family="state_machine",
        mechanism="`block.timestamp` gates a value release or a price, so the "
                  "attacker chooses the block that maximises the payout.",
        impact="Release value at a chosen moment.",
        outcome=_RECEIVE,
        levers=("timing",),
        preconditions=("a timestamp-gated path",),
        signals=("block.timestamp", "deadline", "start", "end", "period"),
        required_any=("block.timestamp", "deadline", "period"),
        probe="Run the path at the boundary timestamps; check the payout.",
        evidence="the timestamp and the payout at each boundary",
        limitations="A miner-controlled timestamp is bounded; the probe must "
                    "state the bound.",
        references=("SWC-116",),
    ),
    ManipulationPrimitive(
        id="frontrun",
        name="Front-run a pending action",
        family="state_machine",
        mechanism="A profitable pending action (deposit, claim, liquidation) can "
                  "be front-run or copied for the attacker's benefit.",
        impact="Take a pending user's profit or position.",
        outcome=_ABSORB,
        levers=("timing",),
        preconditions=("a profitable pending action", "a public mempool"),
        signals=("deposit", "claim", "withdraw", "swap", "liquidate"),
        required_any=("liquidate", "claim"),
        probe="Model the victim's pending call and an attacker call before it; "
              "check the value transfer.",
        evidence="the two orderings and the value delta",
        limitations="Commit-reveal and private mempools defeat it.",
        references=("front-running",),
    ),
    # ------------------------------------------------------------------ #
    # market / accounting: move the number the code settles against
    # ------------------------------------------------------------------ #
    ManipulationPrimitive(
        id="flash-loan-rate-gap",
        name="Flash-move the live rate, settle at the stored one",
        family="market",
        mechanism="A protocol settles a deposit, redemption or claim at a rate "
                  "it cached earlier (a stored price, a last-synced exchange "
                  "rate, a checkpoint), while the live rate is derived from pool "
                  "balances anyone can move. Move the live rate with a flash loan "
                  "or a donation, transact at the stale rate, then unwind the "
                  "move in the same block.",
        impact="Receive more shares or assets than the deposit is worth; the "
                "difference is paid by the holders already in the pool.",
        outcome=_ABSORB,
        levers=("market conditions", "transaction sequence", "timing"),
        preconditions=("a stored/cached rate the settlement reads",
                       "a live rate derived from movable pool balances",
                       "a settlement path (deposit, redeem, claim)"),
        signals=("storedprice", "stored_rate", "storedrate", "lastprice",
                 "cachedprice", "cached_rate", "exchangerate", "exchange_rate",
                 "lastsync", "checkpoint", "settle", "harvest", "accrue",
                 "flashloan", "flash_loan", "flash", "twap", "deviation"),
        required_any=("storedprice", "stored_rate", "storedrate", "lastprice",
                      "cachedprice", "cached_rate", "exchangerate",
                      "exchange_rate", "lastsync", "checkpoint"),
        context_any=("settle", "harvest", "accrue", "deposit", "redeem",
                     "claim", "withdraw"),
        absent_any=("twapdeviation", "deviationbound", "deviation_bound"),
        probe="Move the live rate (donate, large deposit, flash swap), then call "
              "the settlement at the stored rate and unwind; compare the "
              "attacker's value with a fair settlement at the live rate.",
        evidence="the stored and live rate before and after the move, the credit "
                 "the settlement issued, the share price before and after, and "
                 "the other holders' claim value",
        limitations="A settlement that reads the live rate, a TWAP with a "
                    "deviation bound, or a rate that only governance can move "
                    "defeats it. A model witness is not a deployment finding.",
        references=("flash-loan price manipulation", "stale oracle/rate settlement",
                    "hyUSD / Hylo, December 2025"),
    ),
    ManipulationPrimitive(
        id="unbacked-native-mint",
        name="Mint native supply no asset backs, then bridge it out",
        family="accounting",
        mechanism="A chain's native-yield or gas-token module increases supply for "
                  "an accrued claim without proving a matching asset, and the "
                  "bridge credits the destination for supply that was never "
                  "locked or burned on the source. The minted supply leaves the "
                  "chain before anyone reconciles the reserve.",
        impact="Create tokens that never existed and move them off the chain, "
                "draining the destination bridge's backing.",
        outcome=_RECEIVE,
        levers=("account state", "transaction sequence", "inputs"),
        preconditions=("a supply-increase path (mint/accrue/distribute)",
                       "a bridge that credits without a source-side lock or burn",
                       "a reserve that is reconciled later, not per mint"),
        signals=("nativeyield", "native_yield", "yield", "accrued", "accrue",
                 "mint", "bridge", "bridged", "lock", "burn", "backing",
                 "reserve", "totalsupply", "supply", "unbacked"),
        required_any=("nativeyield", "native_yield", "accrued", "backing",
                      "unbacked"),
        context_any=("mint", "bridge", "burn", "lock"),
        probe="Mint or accrue the maximum supply the path allows with no matching "
              "deposit, then bridge it out; check whether supply exceeds backing "
              "and whether the destination credit exceeds the source-side lock.",
        evidence="supply and backing before and after each mint, the bridge "
                 "credit and the source-side burn/lock, and the reserve "
                 "reconciliation window",
        limitations="A mint that requires a realised reserve surplus, a bridge "
                    "that burns before crediting, and a per-mint reconciliation "
                    "defeat it. The bridge's remote leg is not modelled here; "
                    "only the source-side invariant is proved.",
        references=("native yield accounting", "bridge mint/burn conservation",
                    "ApeChain, December 2025"),
    ),
    ManipulationPrimitive(
        id="paymaster-replay",
        name="Replay a sponsored user operation",
        family="accounting",
        mechanism="A paymaster validates a user operation and pays its gas, but "
                  "never consumes the operation's nonce or binds it to one "
                  "settlement, so a bundler that includes the same operation "
                  "again is paid again from the paymaster's deposit.",
        impact="Drain the paymaster's deposit for operations that were never "
               "executed once, and grief the sponsor out of service.",
        outcome=_RECEIVE,
        levers=("transaction sequence", "inputs"),
        preconditions=("a paymaster validation path that sponsors an operation",
                       "no nonce/operation-hash consumption",
                       "a deposit the paymaster pays from"),
        signals=("paymaster", "validatepaymasteruserop", "userop", "useroperation",
                 "entrypoint", "bundler", "nonce", "ophash", "validuntil",
                 "sponsor"),
        required_any=("paymaster", "validatepaymasteruserop", "userop"),
        context_any=("nonce", "ophash", "validuntil", "sponsor"),
        probe="Submit the same user operation twice with one nonce; check whether "
              "the paymaster's deposit is debited once or twice.",
        evidence="the operation hash, the nonce state before and after each "
                 "submission, and the paymaster deposit delta",
        limitations="The EntryPoint's own nonce is not modelled; only the "
                    "paymaster's consumption of it is.",
        references=("ERC-4337", "paymaster replay", "signed-intent replay"),
    ),
    ManipulationPrimitive(
        id="delegation-drain",
        name="Spend a delegated EOA's balance",
        family="authorization",
        mechanism="A delegation designator gives a contract code execution in an "
                  "externally owned account's context. Any function that moves the "
                  "account's balance without a per-transaction consent is a "
                  "standing authority the owner never scoped.",
        impact="Take the delegated account's entire balance in one call.",
        outcome=_BYPASS,
        levers=("account state", "inputs"),
        preconditions=("a delegation installed on the account",
                       "a delegate entry point that moves value",
                       "no per-transaction consent or scoped allowance"),
        signals=("delegate", "delegation", "designator", "7702", "execute",
                 "eoa", "authorization", "consent", "nonce"),
        required_any=("delegate", "delegation", "designator", "7702"),
        context_any=("execute", "call", "transfer", "balance"),
        probe="Install the delegation and call the delegate's value-moving entry "
              "point with no consent record; check whether the EOA's balance moves.",
        evidence="the delegation designator, the call, the balance delta, and "
                 "whether any per-transaction grant was required",
        limitations="A real wallet's signing UI is not modelled; the consent "
                    "record is a declared value.",
        references=("EIP-7702", "delegation drains, 2025"),
    ),
    ManipulationPrimitive(
        id="transient-guard-bypass",
        name="Re-enter past a transient-storage guard",
        family="state_machine",
        mechanism="A reentrancy guard written to transient storage is cleared at "
                  "the end of the transaction. Releasing it before the external "
                  "call returns re-opens the function, so the callback re-enters "
                  "and repeats the effect.",
        impact="Repeat a withdrawal or a credit within one transaction, taking "
               "more than was deposited.",
        outcome=_RECEIVE,
        levers=("transaction sequence", "timing", "account state"),
        preconditions=("a guard implemented with tstore",
                       "the guard released before the external call returns",
                       "a callback the attacker controls"),
        signals=("tstore", "tload", "transient", "nonreentrant", "guard",
                 "callback", "reenter", "assembly"),
        required_any=("tstore", "tload", "transient"),
        context_any=("guard", "nonreentrant", "callback", "reenter"),
        probe="Call the guarded function with a callback that re-enters; check "
              "whether the second entry observes the guard held.",
        evidence="the guard value before and after the external call, and the "
                 "second entry's effect",
        limitations="The callback is a declared input on the call; a real "
                    "attacker contract is not executed.",
        references=("EIP-1153", "transient-storage guards, 2024"),
    ),
    ManipulationPrimitive(
        id="stale-sequencer-price",
        name="Liquidate on a price from before a sequencer outage",
        family="market",
        mechanism="On an L2 the oracle keeps its last answer while the sequencer "
                  "is down. A market that reads the price with no uptime feed "
                  "liquidates a position at a value from before the outage, when "
                  "the borrower could not have acted.",
        impact="Seize collateral at a stale value, and take the liquidation "
               "bonus from a position that was healthy.",
        outcome=_RECEIVE,
        levers=("timing", "market conditions"),
        preconditions=("an L2 deployment",
                       "a price read with no sequencer uptime feed",
                       "a liquidation that acts on that price"),
        signals=("latestrounddata", "sequencer", "uptime", "heartbeat",
                 "graceperiod", "liquidation", "oracle", "updatedat"),
        required_any=("latestrounddata", "sequencer", "uptime"),
        context_any=("liquidation", "borrow", "collateral", "price"),
        probe="Take the sequencer down, advance past the heartbeat, and liquidate; "
              "check whether the market refuses or acts.",
        evidence="the sequencer state, the price timestamp, the block time, and "
                 "the liquidation that followed",
        limitations="Uptime and heartbeat are declared values, not a live feed.",
        references=("Chainlink L2 sequencer guidance", "L2 liquidations, 2022-2023"),
    ),
    ManipulationPrimitive(
        id="tick-price-read",
        name="Price collateral from a concentrated-liquidity spot",
        family="market",
        mechanism="A swap across tick ranges moves a concentrated-liquidity pool's "
                  "spot far more per unit than a full-range pool. A consumer that "
                  "values collateral at that spot borrows against a price it just "
                  "set.",
        impact="Borrow far more than the collateral is worth, leaving bad debt "
               "for the protocol.",
        outcome=_RECEIVE,
        levers=("market conditions", "inputs"),
        preconditions=("a consumer that reads the pool's spot",
                       "a swap that can move it within one transaction",
                       "a borrow or a valuation that trusts the spot"),
        signals=("slot0", "tickbitmap", "tick", "sqrtprice", "concentrated",
                 "liquidity", "observe", "twap", "swap"),
        required_any=("slot0", "tickbitmap", "sqrtprice", "tick"),
        context_any=("borrow", "collateral", "price", "liquidat"),
        probe="Swap to move the spot, then borrow; check whether the borrow "
              "capacity follows the spot or a lagging average.",
        evidence="the spot before and after the swap, the borrow capacity, and "
                 "the debt taken",
        limitations="A constant-product stand-in for concentrated liquidity; the "
                    "tick bitmap itself is not modelled.",
        references=("KyberSwap Elastic, 2023", "CLMM price manipulation"),
    ),
    ManipulationPrimitive(
        id="unverified-bridge-message",
        name="Credit a bridge message that was never proved",
        family="authorization",
        mechanism="The destination credits a value for a message it did not bind "
                  "to a real source-chain event (chain id, non-zero root, payload "
                  "hash), so any caller can submit an arbitrary proof and be paid "
                  "from the destination's reserve.",
        impact="Drain the destination bridge's reserve with messages the source "
               "chain never emitted.",
        outcome=_BYPASS,
        levers=("inputs", "account state"),
        preconditions=("a destination claim path",
                       "a verifier that accepts an unbound proof",
                       "a reserve that pays the claim"),
        signals=("bridge", "claim", "message", "proof", "root", "verify",
                 "sourcechain", "destination", "guardian", "relay"),
        required_any=("bridge", "message", "proof", "guardian"),
        context_any=("claim", "root", "verify", "sourcechain"),
        probe="Submit a proof with a zero root, a foreign chain id, or a payload "
              "hash that does not match; check whether the destination credits it.",
        evidence="the submitted proof, the verifier's decision, and the reserve "
                 "delta",
        limitations="The proof is a declared tuple; a real guardian set or light "
                    "client is not modelled.",
        references=("Nomad, 2022", "Wormhole, 2022", "Poly Network, 2021"),
    ),
    ManipulationPrimitive(
        id="dual-valuation-loop",
        name="Buy at the rate the protocol pays, redeem at the rate it books",
        family="accounting",
        mechanism="A protocol values the same asset two ways: one rate when it "
                  "credits a claim, another when it pays one out. Neither rate "
                  "has to be stale and no external price has to move. Deposit at "
                  "the cheap valuation, redeem at the expensive one, repeat, and "
                  "the difference is taken from the holders who were already in "
                  "the pool.",
        impact="Receive more of the asset than the deposit is worth on every "
                "round trip; the loss lands on the existing depositors.",
        outcome=_RECEIVE,
        levers=("inputs", "transaction sequence"),
        preconditions=("two valuations of the same asset in one protocol",
                       "a deposit/credit path and a redeem/pay path",
                       "a redeem that reads a different rate than the credit"),
        signals=("exchangerate", "exchange_rate", "buyrate", "buy_rate",
                 "payrate", "pay_rate", "payoutrate", "redemptionrate",
                 "pricepershare", "price_per_share", "nav", "pps", "rate",
                 "price", "deposit", "mint", "credit", "redeem", "withdraw",
                 "claim", "payout"),
        required_any=("buyrate", "buy_rate", "payrate", "pay_rate",
                      "payoutrate", "redemptionrate", "pps", "nav",
                      "pricepershare", "price_per_share"),
        context_any=("deposit", "mint", "credit", "redeem", "withdraw", "claim",
                     "payout"),
        absent_any=("singlevaluation", "single_valuation"),
        probe="Deposit a unit at the credit valuation, redeem it at the payout "
              "valuation, and compare the asset returned with the asset "
              "supplied, with the external price held constant.",
        evidence="both rates as the code reads them, the asset supplied and "
                 "returned per loop, the pool's holdings and its book value per "
                 "share before and after, and the other holders' claim value.",
        limitations="A pool that uses one valuation everywhere, a fee that "
                    "exceeds the spread, or a redeem cap defeats it. The model "
                    "fixes the pool's own accounting; a protocol that values "
                    "through an external oracle needs its own reading of that "
                    "oracle.",
        references=("Hylo, December 2025 (hyloSOL paid and booked at different "
                    "rates)", "financial-model inconsistency"),
    ),
    ManipulationPrimitive(
        id="liquidation-feedback",
        name="Liquidate into the pool that prices the collateral",
        family="market",
        mechanism="A liquidation values the collateral and executes the sale "
                  "against the same reserves that price swaps. The mechanism "
                  "therefore moves the price it settles at, and it can move the "
                  "price that decides whether the next position is liquidatable: "
                  "sell into the pool until a solvent position is under water, "
                  "liquidate, and the LP is marked against a price the mechanism "
                  "moved while the external market never moved.",
        impact="A solvent position is liquidated and its collateral is sold at a "
                "price the mechanism created; every LP's mark moves with it.",
        outcome=_ABSORB,
        levers=("market conditions", "transaction sequence", "timing"),
        preconditions=("a liquidation that swaps into the pricing pool",
                       "collateral valued from that pool's reserves",
                       "no external venue, oracle price or slippage bound"),
        signals=("liquidate", "liquidation", "seize", "auction", "swap",
                 "getreserves", "slot0", "reserve", "pool", "amm", "collateral",
                 "ltv", "healthfactor"),
        required_any=("liquidate", "liquidation", "seize", "auction"),
        context_any=("swap", "getreserves", "slot0", "reserve", "pool", "amm"),
        absent_any=("oracle", "chainlink", "twap", "minamountout", "minout",
                    "maxslippage", "slippage"),
        probe="Sell into the pool until a position that is solvent at the "
              "external price is under water at the pool's price, liquidate, and "
              "compare the pool price and the LP claim with the external price "
              "held constant.",
        evidence="the pool price and the external price before and after, the "
                 "collateral sold, the proceeds, the LP claim marked at the "
                 "external price, and the position's health at each step.",
        limitations="An oracle-valued liquidation, an external auction venue or "
                    "a slippage bound defeats it. The model is one pool and one "
                    "borrower; a venue with several pools or a TWAP needs its own "
                    "reading.",
        references=("Omnipair, 2026 (liquidations affect the reserves that price "
                    "swaps)", "mechanism feedback"),
    ),
    ManipulationPrimitive(
        id="univ4-hook-drain",
        name="Untrusted hook drains the singleton",
        family="fund_release",
        mechanism="A v4 pool calls a hook the pool's creator chose. The hook runs "
                  "inside the singleton's locked context, so it can take from the "
                  "manager, re-enter another pool, or leave a delta the caller "
                  "never settles before the lock is released.",
        impact="Tokens leave the shared singleton against pooling positions the "
               "hook's owner never funded.",
        outcome=_RECEIVE,
        levers=("transaction sequence", "account state", "market conditions"),
        preconditions=("a pool whose hook is attacker-chosen or attacker-controlled",
                       "a manager that does not verify the hook before dispatch"),
        signals=("beforeSwap", "afterSwap", "beforeAddLiquidity", "afterAddLiquidity",
                 "beforeRemoveLiquidity", "hook", "poolmanager", "unlock", "lock",
                 "take", "settle", "delta", "modifyLiquidity"),
        required_any=("beforeSwap", "afterSwap", "beforeRemoveLiquidity", "hook"),
        context_any=("poolmanager", "unlock", "take", "settle", "delta"),
        absent_any=("hookAllowlist", "trustedHook", "hookRegistry"),
        probe="Deploy the pool with a hook you control, swap or remove liquidity so "
              "the hook runs, and inside it take from the manager or leave an "
              "unsettled delta; then release the lock without settling.",
        evidence="the hook address and who registered it, the delta at unlock, the "
                 "tokens taken, and the manager balance before and after.",
        limitations="A manager that allow-lists hooks, or a pool whose hook is "
                    "fixed at deployment, defeats it. The venue is priced in "
                    "`manipulation.sandbox` (`univ4`); source detection of a "
                    "hook's trust is not automatic.",
        references=("Uniswap v4 hooks", "singleton lock/unlock"),
    ),
    ManipulationPrimitive(
        id="intent-underfill",
        name="Solver fills the intent below its limit",
        family="fund_release",
        mechanism="A solver fills a user's intent without enforcing the limit the "
                  "intent carried, so the fill completes at a worse price than the "
                  "user signed for and the solver keeps the difference.",
        impact="The user's assets move at a price they never authorized; the "
               "solver captures the shortfall.",
        outcome=_ABSORB,
        levers=("transaction sequence", "timing", "market conditions"),
        preconditions=("an intent that carries a limit or minimum-out",
                       "a fill path that reads the limit but does not enforce it"),
        signals=("intent", "fill", "solver", "minOut", "limitPrice", "quote",
                 "order", "signature", "deadline"),
        required_any=("intent", "fill", "solver"),
        context_any=("minOut", "limitPrice", "quote", "order"),
        absent_any=("require(", "revert", "minOutEnforced"),
        probe="Submit an intent with a limit, fill it at a price past the limit, "
              "and check whether the fill completes and who keeps the difference.",
        evidence="the signed limit, the fill price, the user's received amount and "
                 "the solver's spread.",
        limitations="An on-chain limit check, a keeper that verifies the quote, or "
                    "an auction that enforces the best price defeats it. Priced in "
                    "`manipulation.sandbox` (`intent`); source detection is not "
                    "automatic.",
        references=("intent-based execution", "solver underfill"),
    ),
    ManipulationPrimitive(
        id="memory-offset-overwrite",
        name="Caller-chosen memory offset overwrites the free memory pointer",
        family="authorization",
        mechanism="A router writes an amount at base+offset where offset comes from "
                  "the caller and is only lower-bounded, so an offset that wraps "
                  "rewrites Solidity's free memory pointer at 0x40; the next "
                  "allocation then lands on a call the router already validated and "
                  "the router executes the attacker's call instead.",
        impact="Execute a call the contract never validated -- e.g. transferFrom on "
               "real tokens from every approving victim -- and take the balances.",
        outcome=_RECEIVE,
        levers=("inputs",),
        preconditions=("a caller-supplied memory offset",
                       "a check with no upper bound, or a bound that can wrap"),
        signals=("offset", "ptr", "mstore", "0x40", "swapAndCall", "callback",
                 "assembly"),
        required_any=("offset", "ptr"),
        context_any=("mstore", "mload", "returndatacopy", "call(", "delegatecall"),
        absent_any=("MAX_OFFSET", "withinBound", "_checkOffset"),
        probe="Pass an offset whose base+offset wraps onto 0x40, then have the next "
              "allocation (an approve or call payload) land on a slot the contract "
              "already validated; check which call actually executes.",
        evidence="the validated call, the executed call, and the word at 0x40 before "
                 "and after the write",
        limitations="The model proves the write and the executed call diverge; it does "
                    "not reconstruct a specific router's storage layout or returndata "
                    "copy, so the real target must be replayed.",
        references=("Butter Network router exploit (Defimon advisory)",),
    ),
    ManipulationPrimitive(
        id="multicall-msgvalue-reuse",
        name="Multicall reuses one msg.value across its sub-calls",
        family="accounting",
        mechanism="A router delegatecalls each entry of a multicall in the caller's "
                  "context, so every sub-call observes the full msg.value; a caller "
                  "who pays once and lists N deposit entries is credited N times.",
        impact="Receive several times the value paid and drain the contract's "
               "accounting for the price of one payment.",
        outcome=_RECEIVE,
        levers=("inputs",),
        preconditions=("a multicall that delegatecalls its entries",
                       "a sub-call that credits msg.value"),
        signals=("multicall", "delegatecall", "msg.value", "deposit", "payable"),
        required_any=("multicall", "delegatecall"),
        context_any=("msg.value", "deposit", "payable"),
        absent_any=("valueUsed", "remainingValue", "msg.value -"),
        probe="Call the multicall with one msg.value and two entries that each "
              "credit msg.value; check the credited total against the value paid.",
        evidence="the msg.value received, the number of entries, and the credit "
                 "recorded for each",
        limitations="The model proves the credit arithmetic; a real router's "
                    "delegatecall loop and its accounting must be replayed.",
        references=("multicall msg.value reuse", "router accounting"),
    ),
    ManipulationPrimitive(
        id="self-funded-credit-loop",
        name="Self-funded credit loop",
        family="accounting",
        mechanism="The deposit-recognition path credits an inbound transfer, and the "
                  "payout path emits one, so the protocol's own payment is observed "
                  "back as a fresh deposit: each payout manufactures the deposit that "
                  "justifies the next one, and the protocol pays the attacker with its "
                  "own float without any money moving. The same loop closes when the "
                  "same transfer is credited twice (no idempotency key) or when a "
                  "credit is attributed to an account that never funded it.",
        impact="The protocol's own solver/relayer balance is drained by payouts "
               "against deposits nothing backed; every user of that float loses.",
        outcome=_RECEIVE,
        levers=("transaction sequence", "account state"),
        preconditions=("a credit path that recognises inbound transfers",
                       "a payout that can emit a transfer back into that path"),
        signals=("deposit", "credit", "balance", "refund", "rebate", "payout",
                 "settle", "solver", "relayer", "indexer", "claim"),
        required_any=("solver", "relayer", "indexer", "refund", "rebate"),
        context_any=("deposit", "credit", "balance", "payout", "claim"),
        absent_any=("idempotency", "processedTransfer", "usedHash", "seenNonce",
                    "transferFrom(msg.sender"),
        probe="Make the protocol pay itself (a refund, a rebate, a self-transfer), "
              "then check whether that payment is credited as a new deposit and "
              "settled again; compare the credited total and the payouts against the "
              "value actually received.",
        evidence="the credit recorded for the round trip, the value that actually "
                 "entered, and the cumulative payout",
        limitations="The indexer or solver that trusts the event is off-chain, so "
                    "this models the accounting shape it trusts, not its code; the "
                    "probe must run on the real deployment.",
        references=("Relay, January 2027", "self-funded credit loop"),
    ),
)

BY_ID: dict[str, ManipulationPrimitive] = {p.id: p for p in CATALOG}
BY_FAMILY: dict[str, tuple[ManipulationPrimitive, ...]] = {
    family: tuple(p for p in CATALOG if p.family == family) for family in FAMILIES
}


def validate_catalog() -> list[str]:
    """Return every structural problem; empty means the catalog is sound."""
    problems: list[str] = []
    seen: set[str] = set()
    for primitive in CATALOG:
        if primitive.id in seen:
            problems.append(f"duplicate id {primitive.id!r}")
        seen.add(primitive.id)
        if primitive.family not in FAMILIES:
            problems.append(f"{primitive.id}: unknown family {primitive.family!r}")
        if primitive.outcome not in OUTCOMES:
            problems.append(f"{primitive.id}: outcome {primitive.outcome!r} "
                            "is not one of the three")
        if not primitive.levers or any(l not in LEVERS for l in primitive.levers):
            problems.append(f"{primitive.id}: levers {primitive.levers!r} "
                            "are outside the question")
        if not primitive.required_any:
            problems.append(f"{primitive.id}: no distinctive signal")
        if not set(primitive.required_any) <= set(primitive.signals):
            problems.append(f"{primitive.id}: required_any not a subset of signals")
        for field_name in ("mechanism", "impact", "probe", "evidence",
                           "limitations"):
            if not getattr(primitive, field_name).strip():
                problems.append(f"{primitive.id}: empty {field_name}")
        if not primitive.references:
            problems.append(f"{primitive.id}: no reference")
    for family in FAMILIES:
        if not BY_FAMILY[family]:
            problems.append(f"family {family!r} is empty")
    return problems


MANIPULATION_DOCTRINE = (
    "To find how a protocol can be made to release value, do not start from the "
    "code's categories: start from the value-out paths and ask what the code "
    "believes when it releases. Change that belief (accounting, authorization, "
    "market price, state order) or make the release happen twice, and price the "
    "result. Every mechanism is a lead until its probe runs; a probe that fails "
    "is NOT_REPRODUCED, never clean. The catalog is a map of known mechanisms, "
    "not a list of findings."
)
