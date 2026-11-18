"""Author the UMA OOv3 threat model from the scaffolded skeleton.

Fills summary, assumptions, invariants (covering every critical asset) and the
security-relevant state transitions, then asserts completeness via the engine's
own gate. This is analysis, not code under test.
"""
import json
from blackheart.threatmodel import ThreatModel

TM_PATH = "research/uma-protocol-03/engine/uma_threat_model.json"
tm = ThreatModel.from_dict(json.load(open(TM_PATH)))

tm.summary = (
    "UMA is an optimistic oracle: an asserter bonds collateral on a claim, a disputer bonds "
    "against it, and the DVM (VotingV2) resolves only disputed claims; undisputed claims settle "
    "after liveness. OOv3, OOv2/Managed OOv2, VotingV2/Staker, the cross-chain OracleHub/Spoke, "
    "OptimisticGovernor, MerkleDistributor and the Oval price wrapper all hold or move value on "
    "the basis of these resolutions."
)

for stmt, dep, iff in [
    ("The asserter cannot choose the bond recipient.", "OOv3.settleAssertion", "INV-BOND-RECIPIENT"),
    ("A disputed assertion is resolved only by the DVM price, not by caller input.", "OOv3.disputeAssertion", "INV-SETTLE-ONCE"),
    ("The escrow for a disputed assertion equals 2x the single bond and is fully paid to the winner.", "OOv3 escrow", "INV-BOND-CONSERVATION"),
    ("burnedBondPercentage is in (0,1e18] and collateral finalFee is nonzero, so getMinimumBond > 0.", "OOv3.setAdminProperties / Store", "INV-BOND-CONSERVATION"),
    ("assertionId is a collision-free hash of all identity fields including msg.sender.", "OOv3._getId", "INV-SETTLE-ONCE"),
    ("A settled assertion can never be settled or disputed again.", "OOv3.settled flag", "INV-SETTLE-ONCE"),
    ("Escalation-manager policy is read once at assert time and pinned on the assertion.", "OOv3._getAssertionPolicy", "INV-SETTLE-ONCE"),
    ("Cross-chain price messages are delivered only by the canonical bridge messenger.", "OracleHub/OracleSpoke", "INV-FEE-DIRECTION"),
    ("Only registered contracts may request a DVM price.", "Registry/OracleSpoke", "INV-FEE-DIRECTION"),
    ("Staker reward accrual never mints more UMA than the configured emission supports.", "Staker._updateReward", "INV-STAKE-SOLVENCY"),
    ("An unprivileged caller cannot propose against the managed OOv2 (whitelist on proposer and msg.sender).", "ManagedOptimisticOracleV2", "INV-SETTLE-ONCE"),
    ("Reporter rewards are pulled from the reporter's own float, never from other users' balances.", "OOReporter._prepareReward", "INV-REPORTER-FUNDING"),
]:
    tm.add_assumption(statement=stmt, depends_on=dep, if_false=iff)

invs = [
    ("INV-BOND-CONSERVATION", "For a disputed assertion, total collateral paid out equals total paid in (2*bond).",
     ["assertion-bonds-escrow", "proposer-disputer-bonds"],
     "assertEq(collateral.balanceOf(winner)+collateral.balanceOf(store), 2*bond)", "high"),
    ("INV-BOND-RECIPIENT", "Bond recipient is the asserter iff resolved price == numericalTrue, chosen only from the DVM result.",
     ["proposer-disputer-bonds"], "", "high"),
    ("INV-REWARD-CONSERVATION", "Request rewards are funded by the requester and returned on expiry; a reward is never paid twice.",
     ["request-rewards"], "", "medium"),
    ("INV-FEE-DIRECTION", "Oracle fees flow only into the Store on settlement; no unprivileged caller moves funds out of the Store.",
     ["oracle-fees-store"], "", "high"),
    ("INV-STAKE-SOLVENCY", "For every account balance == cumulativeStake accounting; staked UMA is never double-counted.",
     ["staked-UMA"], "invariant_balanceEqualsCumulativeStake()", "high"),
    ("INV-DELEGATION-CONSERVATION", "Delegated voting power moves by two-way handshake and is never counted twice or redirected.",
     ["delegated-voting-power"], "", "medium"),
    ("INV-OSNAP-EXECUTION", "An OptimisticGovernor proposal executes once, only with a live non-disputed assertion, only its stored transactions.",
     ["governor-controlled-safe-funds"], "", "critical"),
    ("INV-REPORTER-FUNDING", "OOReporter funding comes only from its own balance; deferred payouts are claimable only by their recorded recipient.",
     ["reporter-reward-float", "deferred-payouts"], "", "high"),
    ("INV-SETTLE-ONCE", "No assertion or price request can be settled, disputed, or paid more than once.",
     ["assertion-bonds-escrow", "request-rewards"], "", "high"),
]
for iid, stmt, assets, expr, sev in invs:
    tm.add_invariant(iid, stmt, applies_to=assets, expression=expr, severity_if_broken=sev)

for name, a, b, trig, guard, actors in [
    ("assert", "none", "Asserted", "assertTruth", "bond pulled; identifier+currency whitelisted", ["asserter"]),
    ("dispute", "Asserted", "Disputed", "disputeAssertion", "not expired; 2nd bond pulled; policy.isDisputeAllowed", ["disputer"]),
    ("settle-truthful", "Asserted", "Settled", "settleAssertion", "expirationTime <= now; no dispute", ["anyone"]),
    ("settle-disputed", "Disputed", "Settled", "settleAssertion", "DVM hasPrice; payout to bondRecipient", ["anyone"]),
    ("request-price", "none", "Requested", "requestPrice", "identifier+currency whitelisted; reward pulled", ["anyone"]),
    ("propose", "Requested", "Proposed", "proposePrice", "bond pulled; managed: proposer+msg.sender whitelisted", ["proposer"]),
    ("dvm-resolve", "Disputed", "Resolved", "VotingV2.resolve", "voter commit/reveal", ["voter"]),
    ("osnap-execute", "Proposed", "Executed", "executeProposal", "live assertion; mapping deleted before exec", ["anyone"]),
]:
    tm.add_transition(name, a, b, trigger=trig, guard=guard, authorized_actors=actors)

tm.notes = ("Mission 03. Attacker is unprivileged (no admin key, no governance, no whitelist). "
            "Admin-key-dependent bugs are out of bounty scope.")

open(TM_PATH, "w").write(json.dumps(tm.to_dict(), indent=2))
print("complete:", tm.is_complete())
print("missing:", tm.missing())
