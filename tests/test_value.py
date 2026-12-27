"""Regression tests for the universal value & profitability engine.

The engine (`blackheart.value`) is the single accounting layer the discovery
benchmark, the state-space search, the campaign loop, and the CLI all share. These
tests pin the properties that make it *universal* -- it classifies value by
structure, not by a hand-maintained name list -- and the honesty rules that stop it
fabricating a financial impact.
"""

from __future__ import annotations

from blackheart.value import (
    FieldKind,
    ValueModel,
    analyse,
    classify_field,
    profit_of,
    victim_loss,
)


class _DictTarget:
    """A minimal in-memory Target whose snapshot is its state dict."""

    name = "dict-target"

    def __init__(self, state: dict, step_fn=None):
        self._initial = state
        self._step_fn = step_fn

    def reset(self):
        import copy
        return copy.deepcopy(self._initial)

    def snapshot(self, state):
        return state

    def step(self, state, op, actor, params):
        if self._step_fn is not None:
            self._step_fn(state, op, actor, params)


def _step(action, actor="attacker", params=None):
    from blackheart.models import AttackStep
    return AttackStep(index=0, actor=actor, action=action, params=params or {})


# --------------------------------------------------------------------------- #
# Classification is structural, not a name allow-list
# --------------------------------------------------------------------------- #

def test_plural_balances_is_an_asset_map():
    # The flagship ERC4626 vault uses ``balances``; the old allow-list had only
    # the singular ``balance`` and silently read the vault as having no value.
    assert classify_field("balances", {"attacker": 0, "victim": 0}) is FieldKind.ASSET
    assert classify_field("supplied", {"attacker": 0}) is FieldKind.ASSET


def test_liabilities_and_permissions_require_per_actor_structure():
    assert classify_field("debt", {"attacker": 0}) is FieldKind.LIABILITY
    assert classify_field("borrowed", {"attacker": 0}) is FieldKind.LIABILITY
    assert classify_field("allowance", {"attacker": {"victim": 5}}) is FieldKind.PERMISSION


def test_a_scalar_counter_is_not_a_permission():
    # ``total_authorized`` contains the "authoriz" token but is a counter, not a
    # grant; treating it as a permission would misread the permit target.
    assert classify_field("total_authorized", 100) is FieldKind.OTHER


def test_unknown_map_of_actors_is_read_as_an_asset():
    # A field the name-list has never seen, whose shape is a per-actor map, is
    # still value: that is what makes the engine universal.
    assert classify_field("magic_pool", {"alice": 3, "bob": 0}) is FieldKind.ASSET


def test_protocol_scalar_is_not_attacker_capital():
    # A scalar that names a value-bearing concept (``vault``) but is not a
    # per-actor map is protocol-held value: it is classified, but it is not the
    # attacker's capital.
    model = ValueModel({"vault": 500, "balances": {"attacker": 0, "victim": 0}})
    assert model.kinds["vault"] is FieldKind.PROTOCOL
    assert model.net_capital("attacker") == 0


# --------------------------------------------------------------------------- #
# Profit and victim loss
# --------------------------------------------------------------------------- #

def test_profit_of_reads_real_movement():
    def steal(state, op, actor, params):
        state["balances"]["attacker"] += 50
        state["balances"]["victim"] -= 50

    t = _DictTarget({"balances": {"attacker": 0, "victim": 50}}, steal)
    assert profit_of(t, [_step("steal")]) == 50


def test_profit_of_is_zero_without_an_attacker_actor():
    t = _DictTarget({"total_shares": 10})
    assert profit_of(t, [_step("noop")]) == 0


def test_victim_loss_counts_only_asset_fields():
    start = ValueModel({"balances": {"attacker": 0, "victim": 100},
                        "debt": {"attacker": 0, "victim": 40}})
    end = ValueModel({"balances": {"attacker": 30, "victim": 70},
                      "debt": {"attacker": 0, "victim": 0}})
    # The victim's asset drop (30) counts; the debt drop (40) is not an asset loss.
    assert victim_loss(start, end, "attacker") == 30


def test_analyse_reports_a_fabrication_free_account():
    def noop(state, op, actor, params):
        pass

    t = _DictTarget({"balances": {"attacker": 0, "victim": 0}}, noop)
    acct = analyse(t, [_step("noop")], "x", "noop")
    assert acct.attacker_profit == 0
    assert acct.victim_loss == 0
    assert not acct.financial_impact_established


def test_a_cross_contract_mint_is_unbacked_value_creation():
    """The DVDF false positive: the attacker mints a *token* to donate it.

    The mint is on a contract other than the one whose invariant broke, so the
    "gain" is unbacked value creation -- a DoS lead, not a demonstrated theft.
    """
    def mint(state, op, actor, params):
        state["balances"]["attacker"] += 100
        state["totalSupply"] += 100

    t = _DictTarget({"balances": {"attacker": 0, "victim": 0}, "totalSupply": 0}, mint)
    t.targets = {"Vault": None}
    acct = analyse(t, [_step("Token.mint")], "Vault:erc4626:nonzero-shares")
    assert acct.unbacked_value_creation is True
    assert acct.financial_impact_established  # the state still changed
    assert any("unbacked" in n for n in acct.notes)


def test_an_incomplete_control_replay_never_clears_the_unbacked_caveat():
    """A replay that cannot run is not evidence that the impact stands.

    The control is "the witness minus the cross-contract mint". If one of its
    steps cannot replay, the state it evaluates is not that control, so clearing
    the caveat would claim an impact nothing tested -- the direction that turns a
    DoS lead into a false Critical.
    """
    class _Unreplayable:
        name = "unreplayable"
        targets = {"Vault": None}

        def reset(self):
            return {"balances": {"attacker": 0, "victim": 0}, "totalSupply": 0}

        def snapshot(self, state):
            return state

        def step(self, state, op, actor, params):
            if op == "Token.mint":
                state["balances"]["attacker"] += 100
                state["totalSupply"] += 100
                return
            raise RuntimeError("the step cannot replay on this model")

        def invariants(self):
            class _Inv:
                inv_id = "Vault:erc4626:nonzero-shares"

                def evaluate(self, state):
                    return False

            return [_Inv()]

    acct = analyse(_Unreplayable(), [_step("Token.mint"), _step("Vault.deposit")],
                   "Vault:erc4626:nonzero-shares")
    assert acct.unbacked_value_creation is True
    assert any("did not complete" in note for note in acct.notes), acct.notes


def test_a_same_contract_mint_is_a_real_impact():
    """A public mint on the contract whose invariant broke is a real mint bug."""
    def mint(state, op, actor, params):
        state["balances"]["attacker"] += 100
        state["totalSupply"] += 100

    t = _DictTarget({"balances": {"attacker": 0, "victim": 0}, "totalSupply": 0}, mint)
    acct = analyse(t, [_step("mint")], "conservation:balance-totalSupply")
    assert acct.unbacked_value_creation is False
    assert acct.financial_impact_established


# --------------------------------------------------------------------------- #
# Universality across the real executable targets (regression guard)
# --------------------------------------------------------------------------- #

def test_value_model_never_crashes_on_any_executable_target():
    """The engine must classify *every* target's reset snapshot without raising.

    The original allow-list crashed on some targets and silently read the
    flagship ERC4626 vault (which uses ``balances``, plural) as having no value.
    This pins the structural classification as the fix.
    """
    from blackheart.invariants.registry import available_targets, make_target

    for name in available_targets():
        target = make_target(name)
        ValueModel(target.snapshot(target.reset()))  # must not raise


def test_the_flagship_vault_reports_trackable_value():
    from blackheart.invariants.registry import make_target

    target = make_target("vulnerable")
    model = ValueModel(target.snapshot(target.reset()))
    assert model.attacker_actor() == "attacker"
    # The plural ``balances`` map is the attacker's capital, not an unknown field.
    assert model.kinds["balances"] is FieldKind.ASSET



# --------------------------------------------------------------------------- #
# A composed target: nested sub-snapshots and a solvency break
# --------------------------------------------------------------------------- #

DAO_BANK = """
contract Bank {
    mapping(address => uint256) public balanceOf;
    function deposit() external payable { balanceOf[msg.sender] += msg.value; }
    function withdraw() external {
        uint256 amount = balanceOf[msg.sender];
        require(amount > 0, "nothing to withdraw");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balanceOf[msg.sender] = 0;
    }
    receive() external payable {}
}
"""


def _composed_bank():
    from blackheart.assurance.certify import CertifyConfig, certify
    from blackheart.ingest.protocol import build_protocol
    from blackheart.ingest.solidity import scan_source
    from blackheart.toolchain.enforce import self_test_authority

    surfaces = {c.name: c for c in scan_source(DAO_BANK, "Bank.sol")}
    with self_test_authority("value-test"):
        target, _report = build_protocol(surfaces, infer_links=True, roots=("Bank",))
        cert = certify(target, CertifyConfig(max_depth=3, price_findings=False))
    return target, cert


def test_a_composed_target_is_priced_through_its_value_view():
    """The composed snapshot nests one mapping per contract.

    Read raw, ``Bank`` is not a balance and the attacker is never identified, so a
    drain priced as "no tracked value movement". ``value_snapshot`` flattens it to
    ``Bank.balanceOf``, and the same witness is priced as a real extraction.
    """
    from blackheart.models import AttackStep
    from blackheart.value import analyse

    target, cert = _composed_bank()
    violation = cert.violations[0]
    steps = [AttackStep(**{k: s[k] for k in
                           ("index", "actor", "action", "params", "target_contract",
                            "expected_effect")})
             for s in violation["minimal_sequence"]]
    account = analyse(target, steps, violation["invariant_id"])

    assert "Bank.balanceOf" in account.field_kinds
    assert account.field_kinds["Bank.balanceOf"] == "asset"
    assert account.tracked and account.attacker == "attacker"
    assert account.financial_impact_established
    assert account.attacker_profit > 0
    assert account.unbacked_liability > 0
    assert account.victim_loss > 0
    assert account.actor_profit["attacker"] > 0


def test_a_solvency_shortfall_is_measured_not_guessed():
    from blackheart.value import solvency_shortfall

    single = {"balanceOf": {"victim": 2}, "__balance__": 0}
    assert solvency_shortfall("ether:solvency:balanceOf", single) == 2
    composed = {"Bank.balanceOf": {"victim": 2}, "Bank.__balance__": 1}
    assert solvency_shortfall("Bank:ether:solvency:balanceOf", composed) == 1
    covered = {"Bank.balanceOf": {"victim": 1}, "Bank.__balance__": 3}
    assert solvency_shortfall("Bank:ether:solvency:balanceOf", covered) == 0
    # A non-solvency invariant never has a shortfall.
    assert solvency_shortfall("authorization:owner", {"owner": "x"}) == 0


def test_an_unbacked_claim_is_written_off_across_its_holders():
    from blackheart.value import unbacked_shares

    snapshot = {"Bank.balanceOf": {"attacker": 1, "victim": 2, "keeper": 0},
                "Bank.__balance__": 0}
    shares = unbacked_shares("Bank:ether:solvency:balanceOf", snapshot)
    assert shares == {"attacker": 1, "victim": 2}
    assert sum(shares.values()) == 3

    # A remainder is handed out exactly: 1 unbacked across two equal claims.
    odd = {"Bank.balanceOf": {"attacker": 1, "victim": 1}, "Bank.__balance__": 1}
    shares = unbacked_shares("Bank:ether:solvency:balanceOf", odd)
    assert sum(shares.values()) == 1
    assert set(shares) <= {"attacker", "victim"}


def test_impact_line_names_the_earner_when_it_is_not_the_named_attacker():
    """Any unprivileged account can play the attacker; the line must say who gained."""
    from blackheart.value import impact_line

    line = impact_line({"attacker_profit": -2, "victim_loss": 0, "value_created": 0,
                        "unbacked_liability": 2,
                        "actor_profit": {"attacker": -2, "victim": 2}})
    assert "attacker -2" in line
    assert "unbacked 2" in line
    assert "earner victim +2" in line


def test_a_token_backed_solvency_breach_is_measured_from_the_token_ledger():
    """A DeFi bank is backed by an ERC20, not by ether.

    The invariant names both sides -- ``VulnerableBank:solvency:balanceOf-Token``
    -- but the shortfall was read from the contract's ether ledger, so an ERC20
    bank's unpayable claim measured 0 and the extraction was reported as "value
    created". The backing is the paired token's balance at the contract.
    """
    from blackheart.value import solvency_shortfall, unbacked_shares

    invariant = "VulnerableBank:solvency:balanceOf-SolvencyToken"
    after = {"SolvencyToken.balanceOf": {"VulnerableBank": 0, "attacker": 1},
             "VulnerableBank.balanceOf": {"attacker": 1}}
    assert solvency_shortfall(invariant, after) == 1
    assert unbacked_shares(invariant, after) == {"attacker": 1}

    # A bank that still holds the token is covered: no invented shortfall.
    covered = {"SolvencyToken.balanceOf": {"VulnerableBank": 5, "attacker": 1},
               "VulnerableBank.balanceOf": {"attacker": 1}}
    assert solvency_shortfall(invariant, covered) == 0

    # Backing that cannot be read is unknown, never zero-because-nothing-owed.
    assert solvency_shortfall(invariant,
                              {"VulnerableBank.balanceOf": {"attacker": 1}}) == 0


def test_a_token_backed_breach_prices_the_extraction_and_writes_off_the_claim():
    """The real token-backed fixture, priced on its known witness.

    Before the backing fix this account read ``unbacked_liability 0`` and
    ``value_created 2``: the attacker's 1-token extraction *and* a 1-token claim
    the bank could not pay were both booked as value created from nothing. The
    true account is a 1-token extraction against a 1-token unpayable claim.
    """
    from pathlib import Path

    from blackheart.ingest.protocol import build_protocol
    from blackheart.ingest.solidity import scan_source
    from blackheart.models import AttackStep
    from blackheart.toolchain.enforce import self_test_authority
    from blackheart.value import analyse

    fixture = Path(__file__).resolve().parent / "fixtures" / "solvency"
    files = {p.name: p.read_text(encoding="utf-8") for p in fixture.glob("*.sol")}
    surfaces = {c.name: c for text in files.values() for c in scan_source(text, "f.sol")}
    with self_test_authority("value-test"):
        target, _ = build_protocol(surfaces, infer_links=True, roots=("VulnerableBank",))

    def step(index, action, params):
        return AttackStep(index=index, actor="attacker", action=action,
                          params=params, target_contract="protocol",
                          expected_effect="")

    steps = [step(0, "SolvencyToken.mint", {"to": "attacker", "amount": 1}),
             step(1, "SolvencyToken.approve",
                  {"spender": "VulnerableBank", "amount": 1}),
             step(2, "VulnerableBank.deposit", {"amount": 1}),
             step(3, "VulnerableBank.withdraw", {"amount": 1})]
    account = analyse(target, steps,
                      "VulnerableBank:solvency:balanceOf-SolvencyToken")
    assert account.tracked
    assert account.unbacked_liability == 1, account.to_dict()
    assert account.attacker_profit == 1, account.to_dict()
    assert account.value_created == 0, account.to_dict()
    assert any("solvency broken" in n for n in account.notes)
