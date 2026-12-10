"""A bank that pays a withdrawal twice is caught by a cross-contract invariant.

The token's own ``sum(balanceOf) == totalSupply`` still holds when a bank reuses
a withdrawal balance: the bank merely drains its own token balance. The invariant
that matters is that the token balance the bank holds covers the sum of the
claims it records. These tests pin that derivation, the guarded twin, the
front-door pipeline reaching it, and the alphabet that makes it reachable.
"""

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, build_alphabet, certify
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.pipeline import PipelineConfig, run_source_pipeline

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "solvency"
ERC4626 = Path(__file__).resolve().parents[1] / "harnesses" / "erc4626" / "src"
SOLVENCY_ID = "VulnerableBank:solvency:balanceOf-SolvencyToken"


def _surfaces(directory: Path = FIXTURE) -> dict:
    files = {path.name: path.read_text(encoding="utf-8") for path in directory.glob("*.sol")}
    return {contract.name: contract for text in files.values()
            for contract in scan_source(text, "fixture.sol")}


def test_protocol_derives_a_solvency_invariant_for_a_bank():
    target, _ = build_protocol(_surfaces(), infer_links=True, roots=("VulnerableBank",))
    assert SOLVENCY_ID in {inv.inv_id for inv in target.invariants()}


def test_a_share_vault_is_not_misread_as_an_asset_claim():
    # An ERC4626 vault's balanceOf counts shares, not assets, and its asset calls
    # are modelled inside the vault rather than as a protocol link. No solvency
    # invariant may be derived for it.
    target, _ = build_protocol(_surfaces(ERC4626), infer_links=True)
    assert not [inv for inv in target.invariants() if ":solvency:" in inv.inv_id]


def test_the_certifier_finds_the_double_pay():
    target, _ = build_protocol(_surfaces(), infer_links=True, roots=("VulnerableBank",))
    cert = certify(target, CertifyConfig(
        max_depth=4, max_sequences=1_000_000, price_findings=False))
    assert cert.broke, cert.to_dict()
    assert any(v["invariant_id"] == SOLVENCY_ID for v in cert.violations)


def test_the_guarded_twin_holds_the_invariant():
    target, _ = build_protocol(_surfaces(), infer_links=True, roots=("SafeBank",))
    cert = certify(target, CertifyConfig(
        max_depth=4, max_sequences=1_000_000, price_findings=False))
    assert not any(":solvency:" in v["invariant_id"] for v in cert.violations)


def test_alphabet_covers_actor_values_in_address_domains():
    # The cap must not drop the attacker from an address-typed parameter just
    # because the contract names are declared first.
    target, _ = build_protocol(_surfaces(), infer_links=True, roots=("VulnerableBank",))
    mint_to = {entry.params["to"] for entry in build_alphabet(target)
               if entry.op == "SolvencyToken.mint"}
    assert "attacker" in mint_to


def test_pipeline_reaches_the_solvency_witness_with_a_clean_control(tmp_path):
    result = run_source_pipeline(PipelineConfig(
        source_path=str(FIXTURE), contract_name="VulnerableBank",
        protocol=True, max_depth=4, certify_max_sequences=1_000_000,
        control_source=str(FIXTURE), control_contract="SafeBank",
        in_scope=True, authorization_gate_passed=True, scope_reference="local-fixture",
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status in {"VERIFIED", "REPRODUCED"}, result.to_dict()
    assert result.invariant_id == SOLVENCY_ID
    assert result.verification["checks"]["control_integrity"]["passed"] is True


REENTRANCE = """
contract Reentrance {
    mapping(address => uint256) public balances;
    function donate(address to) public payable { balances[to] += msg.value; }
    function withdraw(uint256 amount) public {
        if (balances[msg.sender] >= amount) {
            (bool result, ) = msg.sender.call{value: amount}("");
            if (result) { amount; }
            balances[msg.sender] -= amount;
        }
    }
    receive() external payable {}
}
"""


def test_the_alphabet_lets_the_actor_fund_itself():
    """The covering set is diagonal, so ``(recipient, amount)`` was mispaired.

    On the canonical re-entrancy target the alphabet held ``(to=attacker,
    value=100)`` and ``(to=victim, value=1)`` but never ``(to=attacker, value=1)``
    -- so "deposit to yourself, then exploit" was unreachable and the only
    witnesses were ones where *another* account did the withdrawing.
    """
    surfaces = {c.name: c for c in scan_source(REENTRANCE, "Reentrance.sol")}
    target, _ = build_protocol(surfaces, infer_links=True, roots=("Reentrance",))
    donate = [(e.actor, e.params) for e in build_alphabet(target)
              if e.op == "Reentrance.donate"]
    assert ("attacker", {"to": "attacker", "__value__": 1}) in donate
    assert ("victim", {"to": "victim", "__value__": 1}) in donate


def test_value_directed_symbols_precede_the_diagonal_filler():
    """A truncated search must try the exploit shapes before the filler.

    ``build_alphabet`` builds the value-directed probes first and then sorted its
    output lexicographically, discarding that priority -- so a budget that cut the
    search short spent it on the diagonal filler before the deposit-to-self shape.
    The order now carries the rank: for one operation the acting-on-self probe
    sorts ahead of every assignment that does not name the actor.
    """
    surfaces = {c.name: c for c in scan_source(REENTRANCE, "Reentrance.sol")}
    target, _ = build_protocol(surfaces, infer_links=True, roots=("Reentrance",))
    donate = [e for e in build_alphabet(target)
              if e.op == "Reentrance.donate" and e.actor == "attacker"]
    self_i = next(i for i, e in enumerate(donate) if e.params.get("to") == "attacker")
    other_i = next((i for i, e in enumerate(donate) if e.params.get("to") != "attacker"), None)
    assert other_i is None or self_i < other_i


def test_the_canonical_reentrancy_attack_is_the_reported_witness():
    """The reported witness must be the attacker's, and it must be priced.

    A witness where the victim re-enters is a true bug but not the attack: the
    operator wants the sequence the attacker runs, with the attacker's gain.
    """
    from blackheart.models import AttackStep
    from blackheart.value import analyse

    surfaces = {c.name: c for c in scan_source(REENTRANCE, "Reentrance.sol")}
    target, _ = build_protocol(surfaces, infer_links=True, roots=("Reentrance",))
    cert = certify(target, CertifyConfig(max_depth=3, price_findings=False))
    assert cert.broke
    priced = []
    for violation in cert.violations:
        steps = [AttackStep(**s) for s in violation["minimal_sequence"]]
        priced.append((analyse(target, steps, violation["invariant_id"]), steps))
    account, steps = max(priced, key=lambda item: item[0].attacker_profit)
    assert account.attacker_profit > 0
    assert account.unbacked_liability > 0
    assert steps[0].actor == "attacker"
    assert steps[-1].actor == "attacker" and steps[-1].action.endswith("withdraw")
