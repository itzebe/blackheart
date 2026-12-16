"""The minimal control a certificate implies, and the proof it holds.

The patch is a *model* patch: it proves a witness is specific to a missing
authorization check. It is never a finding, and a violation it cannot control
(missing debit, wrong arithmetic) is ``NOT_APPLICABLE`` rather than guarded.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize
from blackheart.pipeline import PipelineConfig, run_source_pipeline
from blackheart.patch import Patch, control_for, prove_patch, synthesise_patch
from blackheart.toolchain.enforce import self_test_record

UNGUARDED_OWNER = """
pragma solidity 0.8.20;
contract Access {
    address public owner;
    uint256 public total;
    function setOwner(address who) external { owner = who; }
    function deposit(uint256 amount) external { total += amount; }
}
"""

GUARDED_OWNER = """
pragma solidity 0.8.20;
contract Access {
    address public owner;
    uint256 public total;
    function setOwner(address who) external {
        require(msg.sender == owner, "not owner");
        owner = who;
    }
    function deposit(uint256 amount) external { total += amount; }
}
"""

SOLVENCY_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "solvency"


def _target(source: str, name: str = "Access.sol"):
    surfaces = scan_source(source, name)
    surface = next(s for s in surfaces
                   if s.name in {"Access", "Bank", "UnbackedToken"})
    target, _ = synthesize(surface, registry={s.name: s for s in surfaces})
    return target


def test_an_authorization_witness_yields_a_proven_guard():
    target = _target(UNGUARDED_OWNER)
    certificate = certify(target, CertifyConfig(max_depth=2))
    result = control_for(certificate, target, compatibility=self_test_record(),
                         repository="blackheart")
    assert result.status == "PROVEN", result.reason
    assert result.patch is not None
    assert result.patch.operation == "setOwner"
    assert result.patch.condition == "msg.sender == owner"
    assert result.target_violations and not result.patched_violations


def test_a_composed_authorization_witness_patches_the_named_contract():
    surfaces = {c.name: c for c in scan_source(UNGUARDED_OWNER, "Access.sol")}
    protocol, _ = build_protocol(surfaces)
    certificate = certify(protocol, CertifyConfig(max_depth=2))
    result = control_for(certificate, protocol, compatibility=self_test_record(),
                         repository="blackheart")
    assert result.status == "PROVEN", result.reason
    assert result.patch is not None
    assert result.patch.operation == "Access.setOwner"


def test_a_guarded_owner_write_has_no_authorization_witness():
    target = _target(GUARDED_OWNER)
    certificate = certify(target, CertifyConfig(max_depth=3))
    result = control_for(certificate, target, compatibility=self_test_record(),
                         repository="blackheart")
    assert result.status == "NOT_APPLICABLE"
    assert "no witness" in result.reason


def test_a_missing_debit_is_patched_with_the_missing_write_not_a_guard():
    """The control a solvency witness implies is the debit, not a precondition."""
    files = {path.name: path.read_text(encoding="utf-8")
             for path in SOLVENCY_FIXTURE.glob("*.sol")}
    surfaces = {contract.name: contract for text in files.values()
                for contract in scan_source(text, "fixture.sol")}
    target, _ = build_protocol(surfaces, infer_links=True, roots=("VulnerableBank",))
    certificate = certify(target, CertifyConfig(
        max_depth=4, max_sequences=1_000_000, price_findings=False))
    assert certificate.violations, "the fixture must break its solvency invariant"
    result = control_for(certificate, target, compatibility=self_test_record(),
                         repository="blackheart")
    assert result.status == "PROVEN", result.reason
    assert result.patch is not None
    # The payout is the operation that never reduces the claim it pays.
    assert result.patch.operation == "VulnerableBank.withdraw"
    assert result.patch.strategy == "debit-before-payout"
    assert result.patch.condition == "balanceOf[msg.sender] = 0"
    assert result.target_violations and not result.patched_violations


def test_the_debit_lands_before_the_payout_not_before_the_read():
    """Zeroing before ``amount`` is read would leave the payout with nothing."""
    source = """
contract Bank {
    mapping(address => uint256) public balanceOf;
    function withdraw() external {
        uint256 amount = balanceOf[msg.sender];
        require(amount > 0, "nothing");
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
    }
    receive() external payable {}
}
"""
    target = _target(source, "Bank.sol")
    model = target.op_model("withdraw")
    calls = [i for i, item in enumerate(model.ordered)
             if type(item).__name__ == "_Call"]
    assert calls, "the fixture's withdraw must hold a call"
    from blackheart.patch import _Effect
    patched = target.with_effect(
        "withdraw", _Effect(kind="assign", target="balanceOf",
                            index=("sender",), value=("num", 0)))
    ordered = patched.op_model("withdraw").ordered
    debit = next(i for i, item in enumerate(ordered)
                 if getattr(item, "target", "") == "balanceOf")
    call = next(i for i, item in enumerate(ordered)
                if type(item).__name__ == "_Call")
    assert debit < call, "the debit must run before the payout"
    # ... and after the local read of the claim, so the payout still has value.
    read = next(i for i, item in enumerate(ordered)
                if getattr(item, "local", False)
                and getattr(item, "target", "") == "amount")
    assert read < debit


def test_a_conservation_violation_implies_no_missing_write():
    """An unbacked credit has no payout to debit, so the control is the source."""
    source = """
contract UnbackedToken {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function mint(uint256 amount) external {
        balanceOf[msg.sender] += amount;
    }
}
"""
    target = _target(source, "Token.sol")
    certificate = certify(target, CertifyConfig(max_depth=3))
    assert certificate.violations, "the fixture must break conservation"
    result = control_for(certificate, target, compatibility=self_test_record(),
                         repository="blackheart")
    assert result.status == "NOT_APPLICABLE"
    assert "patched source" in result.reason
    assert result.patch is None


def test_a_patch_that_leaves_the_witness_alive_is_still_violates():
    target = _target(UNGUARDED_OWNER)
    from blackheart.patch import witness_from_certificate

    certificate = certify(target, CertifyConfig(max_depth=2))
    steps, invariant = witness_from_certificate(certificate)
    useless = Patch(strategy="authorization-guard", invariant=invariant,
                    operation="setOwner", condition="true", slot="owner",
                    guard=("bin", "==", ("num", 1), ("num", 1)),
                    detail="deliberately vacuous")
    result = prove_patch(target, useless, steps, compatibility=self_test_record(),
                         repository="blackheart")
    assert result.status == "NOT_APPLICABLE"
    assert "passes for the witness actor" in result.reason
    assert not result.proven


def test_a_witness_that_does_not_reproduce_proves_nothing():
    target = _target(UNGUARDED_OWNER)
    certificate = certify(target, CertifyConfig(max_depth=2))
    from blackheart.patch import witness_from_certificate

    steps, invariant = witness_from_certificate(certificate)
    patch = synthesise_patch(target, steps, invariant)
    assert patch is not None
    # The guarded twin never sees the witness: the target half of the proof
    # fails, so the patch is not credited.
    guarded = _target(GUARDED_OWNER)
    result = prove_patch(guarded, patch, steps, compatibility=self_test_record(),
                         repository="blackheart")
    assert result.status == "NOT_APPLICABLE"
    assert not result.proven


def test_a_record_that_does_not_bind_the_target_blocks_the_proof():
    """The gate decides, not this module: an unbound record is BLOCKED."""
    target = _target(UNGUARDED_OWNER)
    certificate = certify(target, CertifyConfig(max_depth=2))
    result = control_for(certificate, target, compatibility=self_test_record(),
                         repository="someone/else")
    assert result.status == "BLOCKED"
    assert "compatibility gate" in result.reason


def test_the_source_pipeline_records_the_derived_control(tmp_path):
    (tmp_path / "Access.sol").write_text(UNGUARDED_OWNER, encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(tmp_path), contract_name="Access", max_depth=2,
        write_finding=False, patch=True,
        evidence_root=str(tmp_path / "evidence")))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.patch["status"] == "PROVEN", result.patch
    assert result.patch["patch"]["operation"].endswith("setOwner")


# --------------------------------------------------------------------------- #
# The patch as source: the control a PoC runs, not only a model it proves
# --------------------------------------------------------------------------- #

SOURCE_FOR_INSERT = '''
pragma solidity 0.8.20;
contract Bank {
    mapping(address => uint256) public balanceOf;
    // a brace in a comment { is not the body
    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        balanceOf[msg.sender] -= amount;
    }
    function withdraw(uint256 amount, address to) external {
        balanceOf[msg.sender] -= amount;
        payable(to).transfer(amount);
    }
    function label() external pure returns (string memory) {
        return "function withdraw(uint256) { not a body";
    }
}
'''


def test_the_rendered_statement_is_the_models_own_condition():
    from blackheart.patch import render_statement

    guard = Patch(strategy="authorization-guard", invariant="authorization:owner",
                  operation="setOwner", condition="msg.sender == owner")
    debit = Patch(strategy="debit-before-payout", invariant="solvency:balanceOf",
                  operation="withdraw", condition="balanceOf[msg.sender] = 0")
    assert render_statement(guard) == 'require(msg.sender == owner, "blackheart control");'
    assert render_statement(debit) == "balanceOf[msg.sender] = 0;"


def test_the_statement_lands_inside_the_body_not_in_a_comment_or_string():
    from blackheart.patch import patch_source_text

    patched, line = patch_source_text(
        SOURCE_FOR_INSERT, "withdraw", "balanceOf[msg.sender] = 0;", line=6)
    body = patched.split("function withdraw(uint256 amount) external {", 1)[1]
    assert body.lstrip().startswith("balanceOf[msg.sender] = 0;")
    # The overload and the string that spells a body are untouched.
    assert patched.count("balanceOf[msg.sender] = 0;") == 1
    assert '"function withdraw(uint256) { not a body"' in patched
    assert line == 7


def test_the_line_hint_picks_the_overload_the_surface_modelled():
    from blackheart.patch import patch_source_text

    patched, _ = patch_source_text(
        SOURCE_FOR_INSERT, "withdraw", "balanceOf[msg.sender] = 0;", line=10)
    first, second = patched.split("function withdraw(uint256 amount, address to)", 1)
    assert "balanceOf[msg.sender] = 0;" not in first
    assert second.split("external {", 1)[1].lstrip().startswith(
        "balanceOf[msg.sender] = 0;")


def test_a_missing_body_is_an_error_not_a_silent_no_op():
    import pytest

    from blackheart.patch import patch_source_text

    with pytest.raises(ValueError):
        patch_source_text(SOURCE_FOR_INSERT, "deposit", "x = 0;")


def test_a_control_copy_is_renamed_so_it_can_deploy_beside_the_target():
    from blackheart.patch import rename_declarations

    text = '''
contract Token { uint256 public total; }
contract Bank {
    Token public token;
    function pay() external { token.total(); }
}
'''
    renamed, names = rename_declarations(text)
    assert names == ["TokenControl", "BankControl"]
    assert "contract BankControl {" in renamed
    assert "TokenControl public token;" in renamed
    assert "contract Bank {" not in renamed


def test_a_name_inside_a_string_is_not_renamed_but_the_code_is():
    from blackheart.patch import rename_declarations

    renamed, names = rename_declarations(
        'contract Bank { function n() external pure returns (string memory) '
        '{ return "Bank"; } }')
    assert names == ["BankControl"]
    assert "contract BankControl {" in renamed
    assert 'return "Bank";' in renamed  # the string literal is left alone


def test_a_proven_patch_renders_into_a_control_tree(tmp_path):
    """The derived control is a tree a PoC can run, with the statement in place."""
    from blackheart.patch import render_control

    files = {path.name: path.read_text(encoding="utf-8")
             for path in SOLVENCY_FIXTURE.glob("*.sol")}
    surfaces = {contract.name: contract
                for path in SOLVENCY_FIXTURE.glob("*.sol")
                for contract in scan_source(path.read_text(encoding="utf-8"),
                                            str(path))}
    target, _ = build_protocol(surfaces, infer_links=True, roots=("VulnerableBank",))
    certificate = certify(target, CertifyConfig(
        max_depth=4, max_sequences=1_000_000, price_findings=False))
    result = control_for(certificate, target, compatibility=self_test_record(),
                         repository="blackheart")
    assert result.status == "PROVEN", result.reason
    bank = surfaces["VulnerableBank"]
    rendered = render_control(result.patch, bank, source_root=SOLVENCY_FIXTURE,
                              out_dir=tmp_path / "control")
    assert rendered.statement == "balanceOf[msg.sender] = 0;"
    assert rendered.control_contract == "VulnerableBankControl"
    written = (tmp_path / "control" / Path(rendered.path).name).read_text(
        encoding="utf-8")
    body = written.split("contract VulnerableBankControl {", 1)[1]
    withdraw = body.split("function withdraw(uint256 amount) external {", 1)[1]
    assert withdraw.lstrip().startswith("balanceOf[msg.sender] = 0;")
    # The patched tree declares the control under its own name, so it can be
    # deployed beside the target instead of replacing it.
    assert "contract VulnerableBank {" not in written


def test_a_renamed_control_still_declares_the_targets_invariant():
    """The rename is ours, so the comparison is against the un-renamed id."""
    from blackheart.pipeline import _control_declares

    target_id = "VulnerableBank:solvency:balanceOf-SolvencyToken"
    assert _control_declares({target_id}, target_id, "VulnerableBank")
    assert _control_declares(
        {"VulnerableBankControl:solvency:balanceOf-SolvencyTokenControl"},
        target_id, "VulnerableBankControl")
    # A different contract with the same shape is not the control.
    assert not _control_declares(
        {"Other:solvency:balanceOf-OtherToken"}, target_id, "VulnerableBankControl")
