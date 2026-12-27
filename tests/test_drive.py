"""The self-directed driver: it plans the next step itself and says why."""

from __future__ import annotations

from pathlib import Path

from blackheart.drive import DriveResult, drive
from blackheart.drive.planner import (
    P_CLAIM_FALSIFIED,
    P_FLOW_UNGUARDED,
    P_WITNESS,
    plan,
)

VULNERABLE = """
contract Vault {
    address public owner;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }

    function setOwner(address newOwner) external { owner = newOwner; }

    function drain() external {
        require(msg.sender == owner);
        totalSupply = 0;
    }
}
"""

SAFE = ("contract Safe { uint256 public x; address public owner;"
        " constructor() { owner = msg.sender; }"
        " modifier onlyOwner() { require(msg.sender == owner); _; }"
        " function set(uint256 v) external onlyOwner { require(v < 10); x = v; } }")


def test_plan_ranks_a_witness_above_a_claim_above_a_flow():
    actions = plan(
        witnesses=[{"component": "Pool", "invariant_id": "conservation:x",
                    "steps": [1, 2]}],
        claims=[{"status": "FALSIFIED", "subject": "Pool.withdraw",
                 "location": "a.sol:1", "counterexample": "x"}],
        flows=[{"function": "Pool.deposit", "sink": "balances", "guarded": False}],
    )
    kinds = [a.kind for a in actions]
    assert kinds[0] == "witness"
    assert actions[0].priority == P_WITNESS
    assert "claim" in kinds and "flow" in kinds
    # the bands are ordered, not a hidden weight
    witness = next(a for a in actions if a.kind == "witness")
    claim = next(a for a in actions if a.kind == "claim")
    flow = next(a for a in actions if a.kind == "flow")
    assert witness.priority > claim.priority > flow.priority
    assert claim.priority == P_CLAIM_FALSIFIED
    assert flow.priority == P_FLOW_UNGUARDED


def test_plan_is_deterministic_and_explains_every_action():
    signals = dict(
        witnesses=[{"component": "Pool", "invariant_id": "conservation:x", "steps": []}],
        claims=[{"status": "SURVIVED", "subject": "Pool.a", "location": "a.sol:2",
                 "blind_spot": "unbounded loop"}],
        functions=[{"target": "Pool.withdraw", "unguarded": True, "moves_value": True}],
    )
    first = plan(**signals)
    second = plan(**signals)
    assert [a.id for a in first] == [a.id for a in second]
    assert all(a.reason for a in first)


def test_drive_reproduces_a_witness_and_names_the_next_step(tmp_path):
    path = tmp_path / "Vault.sol"
    path.write_text(VULNERABLE, encoding="utf-8")
    result = drive(str(path), max_depth=3,
                   evidence_root=str(tmp_path / "evidence"))
    assert isinstance(result, DriveResult)
    assert result.status == "FOUND", result.as_dict()
    assert result.steps and result.steps[0].action.kind == "witness"
    assert result.steps[0].status == "FOUND"
    assert any("observe" in line for line in result.trace)
    assert any("certify" in line for line in result.trace)
    assert any("plan" in line for line in result.trace)
    # it decides the next thing itself, and says why
    assert result.next_action is not None
    assert result.next_action.reason


def test_drive_applies_an_adversary_profile(tmp_path):
    # The profile reaches the certifier through the same conditioning the
    # standalone search and the pipeline use; the one-transaction actor still
    # reproduces this single-actor takeover.
    path = tmp_path / "Vault.sol"
    path.write_text(VULNERABLE, encoding="utf-8")
    result = drive(str(path), max_depth=4, profile="opportunist",
                   evidence_root=str(tmp_path / "evidence"))
    assert result.status == "FOUND", result.as_dict()
    assert any("condition: profile=opportunist" in line for line in result.trace)


def test_drive_reports_a_bounded_negative_honestly(tmp_path):
    path = tmp_path / "Safe.sol"
    path.write_text(SAFE, encoding="utf-8")
    result = drive(str(path), max_depth=2,
                   evidence_root=str(tmp_path / "evidence"))
    assert result.status == "NO_VIOLATION", result.as_dict()
    assert any("bound" in line.lower() for line in result.trace)


def test_drive_marks_a_language_it_cannot_model_blind(tmp_path):
    path = tmp_path / "main.zig"
    path.write_text("pub fn main() void {}\n", encoding="utf-8")
    result = drive(str(path))
    joined = " ".join(result.trace)
    assert "BLIND" in joined or result.status in ("NO_SURFACE", "LEADS")


def test_drive_returns_a_concrete_next_action_without_prompting(tmp_path):
    path = tmp_path / "Vault.sol"
    path.write_text(VULNERABLE, encoding="utf-8")
    result = drive(str(path), budget=1, max_depth=3,
                   evidence_root=str(tmp_path / "evidence"))
    assert result.next_action is not None
    assert result.next_action.engine in ("poc", "examine", "trace", "compose", "probe")


def _run_vulnerable(tmp_path):
    src = tmp_path / "Vault.sol"
    src.write_text(VULNERABLE)
    return drive(str(src), budget=20, findings_root=str(tmp_path / "f"),
                 evidence_root=str(tmp_path / "e"))


def test_drive_certifies_a_lead_to_a_witness_not_a_lead_list(tmp_path):
    """The act phase runs the certifier: a claim becomes a witness, not a row."""
    result = _run_vulnerable(tmp_path)
    found = [s for s in result.steps if s.status == "FOUND"]
    assert found, "the driver must certify at least one lead to a witness"
    auth = [s for s in found if "authorization:owner" in s.detail]
    assert auth, "setOwner must be certified as an authorization witness"
    assert "setOwner" in auth[0].detail


def test_drive_certifies_a_flow(tmp_path):
    """A dataflow lead is certified, not left as a scanner row."""
    result = _run_vulnerable(tmp_path)
    flow_steps = [s for s in result.steps if s.action.kind == "flow"]
    assert flow_steps
    assert all(s.status != "BLOCKED" for s in flow_steps), \
        "a flow must be certified, not left as a scanner row"


def test_drive_does_not_attribute_a_witness_to_the_wrong_function(tmp_path):
    """deposit's authorization claim must not claim setOwner's witness."""
    result = _run_vulnerable(tmp_path)
    deposit_claim = next(
        s for s in result.steps
        if s.action.kind == "claim" and s.action.target.startswith("Vault.deposit"))
    assert deposit_claim.status == "UNRELATED"
    assert "setOwner" in deposit_claim.detail


def test_drive_blocks_a_lead_it_cannot_certify_with_a_reason(tmp_path):
    """A lead with no executable invariant is BLOCKED with why, never silently listed."""
    result = _run_vulnerable(tmp_path)
    primitive = [s for s in result.steps if s.action.kind == "primitive"]
    assert primitive, "the manipulation lead should be planned"
    assert primitive[0].status == "BLOCKED"
    assert "fork" in primitive[0].detail.lower()


VULNERABLE_VY = """
owner: public(address)
balances: public(HashMap[address, uint256])
totalSupply: public(uint256)

@external
def deposit(amount: uint256):
    self.balances[msg.sender] += amount
    self.totalSupply += amount

@external
def setOwner(newOwner: address):
    self.owner = newOwner
"""


def test_drive_certifies_vyper(tmp_path):
    """Vyper is certified, not merely interrogated."""
    src = tmp_path / "Vault.vy"
    src.write_text(VULNERABLE_VY)
    result = drive(str(src), budget=20, findings_root=str(tmp_path / "f"),
                   evidence_root=str(tmp_path / "e"))
    assert result.language == "vyper"
    found = [s for s in result.steps if s.status == "FOUND"]
    assert found, "Vyper must be certified, not only interrogated"
    assert any("authorization:owner" in s.detail and "setOwner" in s.detail
               for s in found)


def test_interrogate_has_a_vyper_branch(tmp_path):
    from blackheart.interrogate import interrogate

    src = tmp_path / "Vault.vy"
    src.write_text(VULNERABLE_VY)
    verdicts, language, _blind = interrogate(str(src), language="vyper")
    assert language == "vyper"
    assert verdicts, "a Vyper module must produce claims"


def test_drive_iterates_deeper_until_a_lead_is_resolved(tmp_path):
    """At depth 2 the 3-step conservation witness is missed; iterate=2 finds it."""
    src = tmp_path / "Vault.sol"
    src.write_text(VULNERABLE)
    shallow = drive(str(src), budget=20, max_depth=2, iterate=1,
                    findings_root=str(tmp_path / "f1"),
                    evidence_root=str(tmp_path / "e1"))
    deep = drive(str(src), budget=20, max_depth=2, iterate=2,
                 findings_root=str(tmp_path / "f2"),
                 evidence_root=str(tmp_path / "e2"))
    shallow_bounded = [s for s in shallow.steps
                       if s.action.kind == "claim" and "conservation:" in s.detail
                       and s.status == "BOUNDED"]
    deep_found = [s for s in deep.steps
                  if s.action.kind == "claim" and "conservation:" in s.detail
                  and s.status == "FOUND"]
    assert shallow_bounded, "depth 2 should not reach the 3-step witness"
    assert deep_found, "iterate=2 must escalate to depth 3 and find it"


VULNERABLE_RS = """
#[frame_support::pallet]
pub mod pallet {
    #[pallet::storage]
    pub type Total<T> = StorageValue<_, u64, ValueQuery>;
    #[pallet::storage]
    pub type Balances<T> = StorageMap<_, Blake2_128Concat, T::AccountId, u64, ValueQuery>;
    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        pub fn transfer(origin: OriginFor<T>, to: T::AccountId, amount: u64) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(amount > 0u64, Error::<T>::BadInput);
            Self::set_balance(&to, Self::balance(&to).checked_add(amount).ok_or(Error::<T>::BadInput)?);
            Ok(())
        }
    }
}
"""


def test_drive_certifies_a_rust_pallet(tmp_path):
    """A Substrate pallet's conservation break is certified, not merely scanned."""
    src = tmp_path / "lib.rs"
    src.write_text(VULNERABLE_RS)
    result = drive(str(src), budget=20, findings_root=str(tmp_path / "f"),
                   evidence_root=str(tmp_path / "e"))
    assert result.language == "rust"
    found = [s for s in result.steps if s.status == "FOUND"]
    assert found, "the pallet's conservation break must be certified"
    assert any(s.action.kind == "witness" and "conservation" in s.detail
               for s in found)


def test_drive_prices_a_witness(tmp_path):
    """A FOUND step carries the universal value ledger, not just a verdict."""
    result = _run_vulnerable(tmp_path)
    priced = [s for s in result.steps if s.status == "FOUND" and s.value]
    assert priced, "a FOUND step must carry the value ledger"
    assert any(s.value.get("attacker_profit", 0) > 0 for s in priced)


def test_drive_routes_a_decompiled_surface(tmp_path):
    """drive --decompiled surfaces a closed component without pretending it is source."""
    import argparse

    from blackheart.cli import cmd_drive

    text = tmp_path / "decompiled.txt"
    text.write_text("function deposit(uint256 amount) external\n")
    args = argparse.Namespace(tx="", decompiled=str(text), json=False)
    assert cmd_drive(args) == 0


def test_drive_reports_every_violation(tmp_path):
    """Every counterexample is reported, not only the first."""
    result = _run_vulnerable(tmp_path)
    conservation = [s for s in result.steps
                    if s.status == "FOUND" and "conservation" in s.detail]
    assert len(conservation) >= 2


def test_drive_saves_witness_artifacts(tmp_path):
    """A FOUND witness is written to the evidence store as a durable artifact."""
    import json

    _run_vulnerable(tmp_path)
    files = list((tmp_path / "e").glob("witness-*.json"))
    assert files, "a FOUND witness must be written to the evidence store"
    bodies = [json.loads(f.read_text()) for f in files]
    assert any(b["sequence"] for b in bodies), (
        "a witness must carry the attack sequence")


ANCHOR_RS = """
#[program]
pub mod my_program {
    pub fn initialize(ctx: Context<Initialize>) -> Result<()> { Ok(()) }
}
"""


def test_drive_says_anchor_has_no_certifier(tmp_path):
    """An Anchor program is BLIND, pointed at the manual svm study, never faked."""
    src = tmp_path / "lib.rs"
    src.write_text(ANCHOR_RS)
    result = drive(str(src), budget=5, findings_root=str(tmp_path / "f"),
                   evidence_root=str(tmp_path / "e"))
    assert any("Anchor/Solana program" in line and "svm study" in line
               for line in result.trace)


def test_drive_prices_the_campaign(tmp_path):
    """The whole run is priced as one campaign, not one witness at a time."""
    result = _run_vulnerable(tmp_path)
    campaign = result.campaign
    assert campaign["witnesses"] >= 1
    assert campaign["total_attacker_profit"] > 0


def test_drive_writes_a_rust_repro(tmp_path):
    """A Rust pallet witness gets a runnable, model-level repro script."""
    src = tmp_path / "lib.rs"
    src.write_text(VULNERABLE_RS)
    drive(str(src), budget=10, findings_root=str(tmp_path / "f"),
          evidence_root=str(tmp_path / "e"))
    repros = list((tmp_path / "e").glob("repro-*.py"))
    assert repros, "a Rust witness must get a repro script"
    assert "synthesize_pallet" in repros[0].read_text()


def test_drive_campaign_collapses_duplicate_sequences(tmp_path):
    """The same sequence from different actions is one attack."""
    result = _run_vulnerable(tmp_path)
    campaign = result.campaign
    assert campaign["witnesses"] > campaign["distinct_attacks"] >= 1


def test_campaign_prices_ordering_and_multiplicity():
    """[a], [a, a], [a, b] and [b, a] are four distinct attacks."""
    from blackheart.drive import Action, DriveResult, DriveStep

    action = Action(id="a", kind="claim", target="Vault", engine="trace",
                    priority=1, reason="")

    def witness(*ops):
        return DriveStep(action, "FOUND", sequence=[
            {"actor": "attacker", "action": op} for op in ops])

    result = DriveResult(path="x", language="solidity", status="FOUND",
                         steps=[witness("a"), witness("a", "a"),
                                witness("a", "b"), witness("b", "a")])
    campaign = result.campaign
    assert campaign["witnesses"] == 4
    assert campaign["distinct_attacks"] == 4
    assert campaign["max_multiplicity"] == 2
    assert campaign["repeat_attacks"] == 1


def test_cargo_repro_is_unavailable_without_cargo(monkeypatch):
    """No cargo -> UNAVAILABLE, never a false pass."""
    from blackheart.repro.cargo_run import run_pallet_cargo

    monkeypatch.setattr("blackheart.repro.cargo_run._cargo", lambda: None)
    result = run_pallet_cargo("/tmp/pallet.rs", [], "conservation")
    assert result["status"] == "UNAVAILABLE"


def test_campaign_prices_the_marginal_value_of_a_repeat():
    """A repeat is priced by what it adds over the best shorter prefix."""
    from blackheart.drive import Action, DriveResult, DriveStep

    action = Action(id="a", kind="claim", target="Vault", engine="trace",
                    priority=1, reason="")

    def witness(profit, *ops):
        return DriveStep(action, "FOUND",
                         value={"attacker_profit": profit, "victim_loss": 0,
                                "max_extraction": profit},
                         sequence=[{"actor": "attacker", "action": op} for op in ops])

    result = DriveResult(path="x", language="solidity", status="FOUND",
                         steps=[witness(10, "a"), witness(15, "a", "a")])
    campaign = result.campaign
    assert campaign["repeat_attacks"] == 1
    assert campaign["repeat_profit"] == 15
    assert campaign["repeat_marginal"] == 5


def test_cargo_real_returns_a_frame_support_template():
    from blackheart.repro.cargo_run import run_pallet_cargo

    result = run_pallet_cargo("vault.rs", [{"actor": "attacker", "action": "withdraw"}],
                              "conservation", real=True)
    assert result["status"] == "TEMPLATE"
    assert result["kind"] == "frame_support_template"
    assert "construct_runtime!" in result["harness"]
    assert "vault::Config for Test" in result["harness"]


def test_frame_support_template_infers_config_types():
    from blackheart.repro.pallet_cargo import render_frame_support_template

    source = (
        "#[pallet::config]\n"
        "pub trait Config: frame_system::Config {\n"
        "    type RuntimeEvent: From<Event<Self>>;\n"
        "    type Currency: ReservableCurrency<Self::AccountId>;\n"
        "    type WeightInfo: WeightInfo;\n"
        "    type MaxVotes: Get<u32>;\n"
        "}\n"
    )
    out = render_frame_support_template(
        "pallet_democracy", [{"actor": "attacker", "action": "vote"}], source)
    assert "type Currency = Balances;" in out
    assert "Balances: pallet_balances," in out
    assert "type WeightInfo = ();" in out
    assert "TODO: supply `type MaxVotes = ...;`" in out


def test_blocked_actions_do_not_spend_the_budget(tmp_path):
    """A claim the model cannot certify is a routing decision, not an investigation."""
    corpus = Path(__file__).resolve().parents[1] / "harnesses" / "historical-corpus"
    result = drive(str(corpus), budget=3, max_depth=3,
                   evidence_root=str(tmp_path / "e"))
    blocked = [step for step in result.steps if step.status == "BLOCKED"]
    assert len(blocked) > 3, "the fixture must present more blocked claims than the budget"
    assert result.status == "FOUND"


def test_the_drive_composes_a_declared_link(tmp_path):
    """An attacker contract's calls leave the contract: the drive must follow them.

    The single-contract ledger reports ``bank.withdraw`` as LINKED, not modelled.
    The drive turns that into a composition action, certifies it, and reports the
    drain on the vulnerable twin while bounding the guarded one.
    """
    corpus = Path(__file__).resolve().parents[1] / "harnesses" / "historical-corpus"
    result = drive(str(corpus), budget=10, max_depth=3,
                   evidence_root=str(tmp_path / "e"))

    composed = [step for step in result.steps if step.action.kind == "protocol"]
    found = [step for step in composed if step.status == "FOUND"]
    bounded = [step for step in composed if step.status == "BOUNDED"]
    assert any("ReentrancyAttacker -> VulnerableBank" == step.action.target
               for step in found), [s.action.target for s in composed]
    assert any("SafeBankAttacker -> SafeBank" == step.action.target
               for step in bounded), [s.action.target for s in composed]
    # The witness is the drain, not a claim: the attacker deposits and re-enters.
    witness = found[0]
    actions = [str(s.get("action", "")) for s in witness.sequence]
    assert any("deposit" in a for a in actions)
    assert any("withdraw" in a for a in actions)
    assert result.status == "FOUND"
