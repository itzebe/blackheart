"""A certificate witness becomes a source-level Foundry test, or says why not."""

from __future__ import annotations

import json
import subprocess

import pytest

from blackheart.models import AttackStep
from blackheart.pocgen import execute_source_poc, render_source_poc
from blackheart.toolchain.enforce import self_test_record

SOURCE = """
contract Vault {
    mapping(address => uint) public balance;
    uint public totalSupply;
    function mint(uint amount) external { balance[msg.sender] += amount; }
}
"""

STEPS = [AttackStep(index=0, actor="attacker", action="mint",
                    params={"amount": 1}, target_contract="Vault")]


def test_a_conservation_witness_renders_a_real_contract_call():
    candidate = render_source_poc({"Vault.sol": SOURCE}, "Vault", "Vault.sol",
                                  STEPS, "conservation:balance-totalSupply")
    assert candidate.rendered
    assert 'import {Vault} from "../src/Vault.sol";' in candidate.solidity
    assert "vm.prank(attacker);" in candidate.solidity
    assert "target.mint(1);" in candidate.solidity
    assert "target.balance(attacker)" in candidate.solidity
    assert "target.totalSupply()" in candidate.solidity
    assert "require(observed != target.totalSupply()" in candidate.solidity


def test_an_invariant_without_a_renderable_assertion_is_unsupported():
    candidate = render_source_poc({"Vault.sol": SOURCE}, "Vault", "Vault.sol",
                                  STEPS, "invariant:opaque")
    assert candidate.status == "UNSUPPORTED"
    assert not candidate.rendered
    assert "conservation" in candidate.reason


def test_authorization_solvency_and_bounded_assertions_render():
    auth = render_source_poc({"Vault.sol": SOURCE}, "Vault", "Vault.sol",
                             STEPS, "authorization:owner")
    assert auth.rendered and "address initialOwner = target.owner();" in auth.solidity
    assert "target.owner() != initialOwner" in auth.solidity
    solvency = render_source_poc({"Vault.sol": SOURCE}, "Vault", "Vault.sol",
                                 STEPS, "solvency:balance-totalSupply")
    assert solvency.rendered and "target.balance() < target.totalSupply()" in solvency.solidity
    bounded = render_source_poc({"Vault.sol": SOURCE}, "Vault", "Vault.sol",
                                STEPS, "bounded:totalSupply-100")
    assert bounded.rendered and "target.totalSupply() > 100" in bounded.solidity


def test_a_rendered_candidate_runs_under_the_gate():
    candidate = render_source_poc({"Vault.sol": SOURCE}, "Vault", "Vault.sol",
                                  STEPS, "conservation:balance-totalSupply")

    def runner(cmd, cwd, timeout):
        payload = {"test/Poc.t.sol:BlackheartCertificateTest": {
            "passed": ["test_certificate_witness()"],
        }}
        return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")

    outcome = execute_source_poc(
        candidate, compatibility=self_test_record(), target_component="ingest:Vault",
        repository="blackheart", runner=runner,
    )
    assert outcome.status == "PASS"
    assert outcome.test_name == "test_certificate_witness"


def test_without_a_record_the_poc_is_blocked_and_nothing_runs():
    candidate = render_source_poc({"Vault.sol": SOURCE}, "Vault", "Vault.sol",
                                  STEPS, "conservation:balance-totalSupply")
    calls = []

    def runner(cmd, cwd, timeout):
        calls.append(cmd)
        raise AssertionError("blocked PoC must not invoke forge")

    outcome = execute_source_poc(
        candidate, compatibility=None, target_component="ingest:Vault",
        repository="blackheart", runner=runner,
    )
    assert outcome.status == "BLOCKED"
    assert calls == []


def test_arguments_keep_declaration_order_not_alphabetical_order():
    step = AttackStep(index=0, actor="attacker", action="transfer",
                      params={"to": "victim", "amount": 7}, target_contract="Vault")
    candidate = render_source_poc({"Vault.sol": SOURCE}, "Vault", "src/Vault.sol",
                                  [step], "conservation:balance-totalSupply")
    assert candidate.rendered
    assert "target.transfer(victim, 7);" in candidate.solidity
    assert 'from "../src/Vault.sol"' in candidate.solidity


def test_an_unknown_actor_is_unsupported_not_silently_the_victim():
    step = AttackStep(index=0, actor="admin", action="mint", params={"amount": 1})
    candidate = render_source_poc({"Vault.sol": SOURCE}, "Vault", "Vault.sol",
                                  [step], "conservation:balance-totalSupply")
    assert candidate.status == "UNSUPPORTED"
    assert "actor" in candidate.reason


def test_constructor_arguments_are_rendered_not_inferred():
    candidate = render_source_poc(
        {"Vault.sol": SOURCE}, "Vault", "Vault.sol", STEPS,
        "conservation:balance-totalSupply", constructor_args=[7, "0x1111111111111111111111111111111111111111"])
    assert candidate.rendered
    assert "new Vault(7, address(uint160(" in candidate.solidity
    assert candidate.constructor_args == (7, "0x1111111111111111111111111111111111111111")


def test_a_deployed_address_targets_the_forked_contract_instead_of_deploying():
    candidate = render_source_poc(
        {"Vault.sol": SOURCE}, "Vault", "Vault.sol", STEPS,
        "conservation:balance-totalSupply",
        deployed_address="0x2222222222222222222222222222222222222222")
    assert candidate.rendered
    assert "Vault target = Vault(address(uint160(" in candidate.solidity
    assert "new Vault()" not in candidate.solidity


def test_proxy_mode_deploys_an_implementation_behind_a_delegatecall_proxy():
    candidate = render_source_poc(
        {"Vault.sol": SOURCE}, "Vault", "Vault.sol", STEPS,
        "conservation:balance-totalSupply", proxy=True)
    assert candidate.rendered
    assert "contract BHProxy" in candidate.solidity
    assert "delegatecall" in candidate.solidity
    assert "Vault target = Vault(address(proxy))" in candidate.solidity


def test_fork_flags_reach_the_forge_command():
    candidate = render_source_poc(
        {"Vault.sol": SOURCE}, "Vault", "Vault.sol", STEPS,
        "conservation:balance-totalSupply")
    seen = {}

    def runner(cmd, cwd, timeout):
        seen["cmd"] = cmd
        payload = {"test/Poc.t.sol:BlackheartCertificateTest": {
            "passed": ["test_certificate_witness()"]}}
        return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")

    outcome = execute_source_poc(
        candidate, compatibility=self_test_record(), target_component="ingest:Vault",
        repository="blackheart", runner=runner, fork_url="https://rpc.invalid",
        fork_block=42)
    assert outcome.status == "PASS"
    assert "--fork-url" in seen["cmd"]
    assert "--fork-block-number" in seen["cmd"]


def test_proxy_and_helper_deployments_are_rendered_explicitly():
    from blackheart.pocgen import render_source_poc
    steps = [AttackStep(index=0, actor="attacker", action="deposit",
                        params={"amount": 1}, target_contract="Vault")]
    candidate = render_source_poc(
        {"Vault.sol": "contract Vault { function deposit(uint256) external {} }"},
        "Vault", "Vault.sol", steps, "conservation:balance-totalSupply",
        constructor_args=[7], proxy=True,
        helper_deployments=(("Token", [1000]),))
    assert candidate.rendered
    assert "import {Vault, Token}" in candidate.solidity
    assert "contract BHProxy" in candidate.solidity
    assert "Token token = new Token(1000);" in candidate.solidity
    assert "new Vault(7)" in candidate.solidity
    assert candidate.proxy is True
    assert [name for name, _ in candidate.helpers] == ["Token"]


def test_deployed_address_targets_an_existing_contract():
    from blackheart.pocgen import render_source_poc
    steps = [AttackStep(index=0, actor="attacker", action="deposit",
                        params={"amount": 1}, target_contract="Vault")]
    candidate = render_source_poc(
        {"Vault.sol": "contract Vault { function deposit(uint256) external {} }"},
        "Vault", "Vault.sol", steps, "conservation:balance-totalSupply",
        deployed_address="0x" + "11" * 20)
    assert candidate.rendered
    assert "Vault(address(uint160(" in candidate.solidity
    assert "new Vault" not in candidate.solidity


ETHER_SOURCE = """
contract Bank {
    mapping(address => uint256) public balanceOf;
    uint256 public total;
    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        total += msg.value;
    }
    function withdraw() external {
        uint256 amount = balanceOf[msg.sender];
        require(amount > 0);
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        balanceOf[msg.sender] = 0;
        total -= amount;
    }
    receive() external payable {}
}
"""

ETHER_REENTRY_STEPS = [
    AttackStep(index=0, actor="attacker", action="deposit",
               params={"__value__": 1}, target_contract="Bank"),
    AttackStep(index=1, actor="victim", action="deposit",
               params={"__value__": 1}, target_contract="Bank"),
    AttackStep(index=2, actor="victim", action="withdraw",
               params={"__reenter__": "Bank.withdraw"}, target_contract="Bank"),
]


def test_an_ether_reentry_witness_renders_a_real_callback_harness():
    candidate = render_source_poc(
        {"Bank.sol": ETHER_SOURCE}, "Bank", "Bank.sol",
        ETHER_REENTRY_STEPS, "ether:solvency:balanceOf")
    assert candidate.rendered
    assert "contract BHReentrantActor" in candidate.solidity
    assert "runReentrant" in candidate.solidity
    assert "address(target).balance < observed" in candidate.solidity
    assert "vm.deal(address(victimActor), 100 ether);" in candidate.solidity


def test_an_ether_solvency_without_reentry_still_renders():
    steps = [AttackStep(index=0, actor="attacker", action="deposit",
                        params={"__value__": 1}, target_contract="Bank")]
    candidate = render_source_poc(
        {"Bank.sol": ETHER_SOURCE}, "Bank", "Bank.sol",
        steps, "ether:solvency:balanceOf")
    assert candidate.rendered
    assert "target.deposit{value: 1}();" in candidate.solidity
    assert "BHReentrantActor" not in candidate.solidity


PARAM_ETHER = """
pragma solidity ^0.8.20;
contract Bank {
    mapping(address => uint256) public balanceOf;
    function deposit() external payable { balanceOf[msg.sender] += msg.value; }
    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
    }
    receive() external payable {}
}
"""


def test_an_ether_reentry_step_with_arguments_encodes_them():
    """A callback step is a real call: its arguments go into the calldata.

    The renderer used to refuse any re-entrant step with ordinary arguments,
    which made a witness like ``withdraw(i)`` that also re-enters unrenderable.
    The arguments are now encoded against the declared types, so the callback
    exercises the same operation the model did, and it carries its own calldata
    so it can re-enter a different operation.
    """
    steps = [
        AttackStep(index=0, actor="attacker", action="deposit",
                   params={"__value__": 1}, target_contract="Bank"),
        AttackStep(index=1, actor="attacker", action="withdraw",
                   params={"amount": 1, "__reenter__": "Bank.deposit"},
                   target_contract="Bank"),
    ]
    candidate = render_source_poc(
        {"Bank.sol": PARAM_ETHER}, "Bank", "Bank.sol",
        steps, "ether:solvency:balanceOf")
    assert candidate.rendered, candidate.to_dict()
    assert 'abi.encodeWithSignature("withdraw(uint256)", 1)' in candidate.solidity
    assert 'abi.encodeWithSignature("deposit()")' in candidate.solidity


def test_a_protocol_ether_solvency_delegates_to_the_source_renderer():
    from blackheart.ingest.solidity import scan_source
    from blackheart.pocgen import render_protocol_poc

    surfaces = {c.name: c for c in scan_source(ETHER_SOURCE, "Bank.sol")}
    candidate = render_protocol_poc(
        {"Bank.sol": ETHER_SOURCE}, surfaces, ETHER_REENTRY_STEPS,
        "Bank:ether:solvency:balanceOf")
    assert candidate.rendered
    assert "contract BHReentrantActor" in candidate.solidity
    assert "address(target).balance < observed" in candidate.solidity


def test_a_poc_does_not_copy_the_repository_test_tree():
    candidate = render_source_poc(
        {"Bank.sol": ETHER_SOURCE,
         "test/Bank.t.sol": 'import "forge-std/Test.sol";'},
        "Bank", "Bank.sol", ETHER_REENTRY_STEPS, "ether:solvency:balanceOf")
    assert candidate.rendered
    assert "Bank.sol" in candidate.sources
    assert "test/Bank.t.sol" not in candidate.sources


def test_a_fixture_target_under_tests_is_kept_while_other_tests_are_dropped():
    candidate = render_source_poc(
        {"tests/fixtures/Bank.sol": ETHER_SOURCE,
         "tests/fixtures/Bank.t.sol": 'import "forge-std/Test.sol";'},
        "Bank", "tests/fixtures/Bank.sol", ETHER_REENTRY_STEPS,
        "ether:solvency:balanceOf")
    assert candidate.rendered
    assert "tests/fixtures/Bank.sol" in candidate.sources
    assert "tests/fixtures/Bank.t.sol" not in candidate.sources


# --------------------------------------------------------------------------- #
# B2: automatic harness completion -- infer what the surface makes inferable.
# --------------------------------------------------------------------------- #

ASSET_VAULT = """
contract Token {
    mapping(address => uint) public balanceOf;
    uint public totalSupply;
}

contract Vault {
    Token public asset;
    uint public fee;
    mapping(address => uint) public balance;
    uint public totalSupply;
    constructor(Token _asset, uint _fee) { asset = _asset; fee = _fee; }
    function mint(uint amount) external { balance[msg.sender] += amount; }
}
"""

UNINFERABLE_VAULT = """
interface IAsset { function transfer(address, uint) external returns (bool); }
contract Vault {
    IAsset public asset;
    mapping(address => uint) public balance;
    uint public totalSupply;
    constructor(IAsset _asset) { asset = _asset; }
    function mint(uint amount) external { balance[msg.sender] += amount; }
}
"""


def test_constructor_args_and_helpers_are_inferred_from_the_surface():
    candidate = render_source_poc({"Vault.sol": ASSET_VAULT}, "Vault", "Vault.sol",
                                  STEPS, "conservation:balance-totalSupply")
    assert candidate.rendered, candidate.reason
    assert "Token token = new Token();" in candidate.solidity
    assert "new Vault(token, 1);" in candidate.solidity
    assert "inferred from the surface" in candidate.reason
    assert [name for name, _ in candidate.helpers] == ["Token"]


def test_an_uninferable_constructor_is_incomplete_not_invented():
    candidate = render_source_poc({"Vault.sol": UNINFERABLE_VAULT}, "Vault",
                                  "Vault.sol", STEPS,
                                  "conservation:balance-totalSupply")
    assert candidate.status == "INCOMPLETE"
    assert not candidate.rendered
    assert "cannot" in candidate.reason and "infer" in candidate.reason


def test_an_explicit_argument_still_wins_over_inference():
    candidate = render_source_poc({"Vault.sol": ASSET_VAULT}, "Vault", "Vault.sol",
                                  STEPS, "conservation:balance-totalSupply",
                                  constructor_args=["0x" + "11" * 20, 7])
    assert candidate.rendered
    assert "new Vault(address(uint160(" in candidate.solidity
    assert ", 7);" in candidate.solidity


VULNERABLE_VAULT = """
contract Vault {
    mapping(address => uint) public balance;
    uint public totalSupply;
    function mint(uint amount) external { balance[msg.sender] += amount; }
}
"""

GUARDED_VAULT = """
contract Vault {
    mapping(address => uint) public balance;
    uint public totalSupply;
    function mint(uint amount) external { balance[msg.sender] += amount; totalSupply += amount; }
}
"""


def _forge_available() -> bool:
    from blackheart.engines.solidity.base import resolve_tool

    return resolve_tool("forge") is not None


@pytest.mark.live
def test_a_source_witness_runs_as_a_foundry_poc_and_fails_on_the_guarded_twin():
    """The acceptance bar: PASS on the vulnerable source, FAIL on the control."""
    if not _forge_available():
        pytest.skip("forge is not installed; the PoC run is a named gap")
    invariant = "conservation:balance-totalSupply"
    vulnerable = render_source_poc({"Vault.sol": VULNERABLE_VAULT}, "Vault",
                                   "Vault.sol", STEPS, invariant)
    guarded = render_source_poc({"Vault.sol": GUARDED_VAULT}, "Vault",
                                "Vault.sol", STEPS, invariant)
    assert vulnerable.rendered and guarded.rendered
    reproduced = execute_source_poc(
        vulnerable, compatibility=self_test_record(),
        target_component="ingest:Vault", repository="blackheart", timeout=600)
    controlled = execute_source_poc(
        guarded, compatibility=self_test_record(),
        target_component="ingest:Vault", repository="blackheart", timeout=600)
    assert reproduced.status == "PASS", reproduced.detail
    assert controlled.status == "FAIL", controlled.detail


# --------------------------------------------------------------------------- #
# Typed arguments and the differential control test
# --------------------------------------------------------------------------- #

PROTOCOL_SOURCES = {"Bank.sol": """
pragma solidity ^0.8.20;
contract Token {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    function mint(address to, uint256 amount) external { balanceOf[to] += amount; }
    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount; return true; }
    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount); balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount; return true; }
    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(allowance[from][msg.sender] >= amount);
        allowance[from][msg.sender] -= amount;
        require(balanceOf[from] >= amount);
        balanceOf[from] -= amount; balanceOf[to] += amount; return true; }
}
contract Bank {
    Token public token;
    mapping(address => uint256) public balanceOf;
    constructor(Token t) { token = t; }
    function deposit(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        balanceOf[msg.sender] += amount; }
    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        token.transfer(msg.sender, amount); }
}
contract SafeBank {
    Token public token;
    mapping(address => uint256) public balanceOf;
    constructor(Token t) { token = t; }
    function deposit(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        balanceOf[msg.sender] += amount; }
    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        balanceOf[msg.sender] -= amount;
        token.transfer(msg.sender, amount); }
}
"""}


def _protocol_witness():
    from blackheart.models import AttackStep

    return [
        AttackStep(index=0, actor="attacker", action="Token.approve",
                   params={"spender": "Bank", "amount": 1}),
        AttackStep(index=1, actor="attacker", action="Token.mint",
                   params={"to": "attacker", "amount": 2}),
        AttackStep(index=2, actor="attacker", action="Bank.deposit",
                   params={"amount": 1}),
        AttackStep(index=3, actor="attacker", action="Bank.withdraw",
                   params={"amount": 1}),
    ]


def _render_protocol(control_name=""):
    from blackheart.ingest.solidity import scan_source
    from blackheart.pocgen import render_protocol_poc

    files = dict(PROTOCOL_SOURCES)
    surfaces = {s.name: s for s in scan_source("\n".join(files.values()), "Bank.sol")}
    return render_protocol_poc(
        files, surfaces, _protocol_witness(),
        "Bank:solvency:balanceOf-Token", control_name=control_name)


def test_an_address_typed_argument_naming_a_contract_renders_its_address():
    candidate = _render_protocol()
    assert candidate.rendered, candidate.reason
    assert "approve(address(bank), 1)" in candidate.solidity, candidate.solidity
    assert "approve(0, 1)" not in candidate.solidity


def test_a_value_parameter_is_not_passed_as_an_argument():
    from blackheart.models import AttackStep
    from blackheart.ingest.solidity import scan_source
    from blackheart.pocgen import render_protocol_poc

    files = dict(PROTOCOL_SOURCES)
    surfaces = {s.name: s for s in scan_source("\n".join(files.values()), "Bank.sol")}
    steps = _protocol_witness()
    steps[2] = AttackStep(index=2, actor="attacker", action="Bank.deposit",
                          params={"amount": 1, "__value__": 7})
    candidate = render_protocol_poc(files, surfaces, steps,
                                    "Bank:solvency:balanceOf-Token")
    assert candidate.rendered, candidate.reason
    assert "bank.deposit{value: 7}(1)" in candidate.solidity, candidate.solidity


def test_the_control_test_is_rendered_when_a_twin_is_named():
    candidate = _render_protocol(control_name="SafeBank")
    assert candidate.rendered, candidate.reason
    assert candidate.control_test_name == "test_control_rejects"
    assert "function test_control_rejects()" in candidate.solidity
    # The control function routes the same steps to the control's variable.
    control_body = candidate.solidity.split("function test_control_rejects()", 1)[1]
    assert "safeBank." in control_body
    assert "require(token.balanceOf(address(safeBank)) < safeBank.balanceOf(attacker)" \
        in control_body


def test_no_control_test_without_a_twin():
    candidate = _render_protocol()
    assert candidate.control_test_name == ""
    assert "test_control_rejects" not in candidate.solidity


def test_a_control_that_rejects_the_witness_reads_as_the_good_answer():
    """``poc-control FAIL`` is the specific-PoC case, and must say so.

    The control runs the same steps with the same violation assertion against
    the guarded twin; its invariant holds, so the assertion cannot. The stage
    used to report the raw "its assertion did not hold", which reads as a failed
    check when it is the strongest result the run can produce.
    """
    from blackheart.pipeline import _control_stage_detail

    rejected = _control_stage_detail("FAIL", "its assertion did not hold")
    assert "rejected the witness" in rejected
    assert "specific to the vulnerable target" in rejected
    reproduced = _control_stage_detail("PASS", "its assertion held")
    assert "not specific" in reproduced
    assert _control_stage_detail("BLOCKED", "no compatibility record") == (
        "no compatibility record")


def test_only_a_passing_poc_with_a_rejecting_control_is_a_distinct_engine():
    from blackheart.pipeline import PipelineConfig, PipelineResult, _verifier_engine

    result = PipelineResult(status="VERIFIED", target="ingest:Bank",
                            invariant_id="Bank:solvency:balanceOf-Token",
                            address="0x" + "1" * 40, chain_id=1)
    config = PipelineConfig(source_path=".", verifier_engine="statespace")
    result.poc = {"status": "PASS"}
    result.poc_control = {"status": "FAIL"}
    assert _verifier_engine(config, result) == "foundry"
    result.poc_control = {"status": "PASS"}
    assert _verifier_engine(config, result) == "statespace"


def test_the_solvency_assertion_covers_the_actors_the_witness_used():
    """A claim belongs to the account that deposited, not to ``attacker``.

    The model's predicate is "the token balance covers the sum of the claims".
    The rendered test asserted ``balanceOf(attacker)`` whatever the witness did,
    so a witness whose actor was ``victim`` failed on a real violation -- the
    PoC reported FAIL on a bug that was there.
    """
    from blackheart.ingest.solidity import scan_source
    from blackheart.models import AttackStep
    from blackheart.pocgen import render_protocol_poc

    files = dict(PROTOCOL_SOURCES)
    surfaces = {s.name: s for s in scan_source("\n".join(files.values()), "Bank.sol")}
    steps = [
        AttackStep(index=0, actor="attacker", action="Token.mint",
                   params={"to": "victim", "amount": 2}),
        AttackStep(index=1, actor="victim", action="Token.approve",
                   params={"spender": "Bank", "amount": 2}),
        AttackStep(index=2, actor="victim", action="Bank.deposit",
                   params={"amount": 2}),
        AttackStep(index=3, actor="victim", action="Bank.withdraw",
                   params={"amount": 1}),
    ]
    candidate = render_protocol_poc(
        files, surfaces, steps, "Bank:solvency:balanceOf-Token")
    assert candidate.rendered, candidate.reason
    assert ("bank.balanceOf(attacker) + bank.balanceOf(victim)"
            in candidate.solidity), candidate.solidity


# --------------------------------------------------------------------------- #
# round-trip:share-issuance
# --------------------------------------------------------------------------- #

SHARE_VAULT = """
contract ShareVault {
    mapping(address => uint256) public shares;
    uint256 public totalShares;
    uint256 public totalAssets = 1000;
    function deposit(uint256 assets) external {
        uint256 s = totalShares == 0 ? assets : assets * totalShares / totalAssets;
        shares[msg.sender] += s;
        totalShares += s;
        totalAssets += assets;
    }
}
"""

SHARE_VAULT_GUARDED = """
contract ShareVaultGuarded {
    mapping(address => uint256) public shares;
    uint256 public totalShares;
    uint256 public totalAssets = 1000;
    function deposit(uint256 assets) external {
        uint256 s = totalShares == 0 ? assets : assets * totalShares / totalAssets;
        require(s > 0, "zero shares");
        shares[msg.sender] += s;
        totalShares += s;
        totalAssets += assets;
    }
}
"""


def test_a_round_trip_witness_asserts_every_deposit_issued_shares():
    steps = [AttackStep(index=0, actor="attacker", action="deposit",
                        params={"assets": 1}, target_contract="ShareVault")]
    candidate = render_source_poc({"Vault.sol": SHARE_VAULT}, "ShareVault",
                                  "Vault.sol", steps, "round-trip:share-issuance")
    assert candidate.rendered, candidate.to_dict()
    # The supply is snapshotted before the witness and compared after, because a
    # rendered test can only observe the two ends.
    assert "uint256 supplyBefore = target.totalShares();" in candidate.solidity
    assert ("require(target.totalShares() < supplyBefore + 1, "
            "\"invariant held: every deposit issued shares\");") in candidate.solidity


def test_a_round_trip_twin_in_another_file_is_imported_separately():
    steps = [AttackStep(index=0, actor="attacker", action="deposit",
                        params={"assets": 1}, target_contract="ShareVault")]
    candidate = render_source_poc(
        {"Vault.sol": SHARE_VAULT, "Twin.sol": SHARE_VAULT_GUARDED},
        "ShareVault", "Vault.sol", steps, "round-trip:share-issuance",
        control_name="ShareVaultGuarded")
    assert candidate.rendered, candidate.to_dict()
    # Importing the twin from the target's own file would not compile.
    assert 'import { ShareVaultGuarded } from "../src/Twin.sol";' in candidate.solidity
    assert "function test_control_rejects() public {" in candidate.solidity
    assert "control.totalShares()" in candidate.solidity


def test_a_round_trip_witness_with_no_positive_deposit_is_incomplete():
    steps = [AttackStep(index=0, actor="attacker", action="deposit",
                        params={"assets": 0}, target_contract="ShareVault")]
    candidate = render_source_poc({"Vault.sol": SHARE_VAULT}, "ShareVault",
                                  "Vault.sol", steps, "round-trip:share-issuance")
    assert candidate.status == "INCOMPLETE"
    assert "prove nothing" in candidate.reason


def test_a_round_trip_contract_with_no_supply_getter_is_incomplete():
    source = """
contract NoSupply {
    uint256 private supply;
    function deposit(uint256 assets) external { supply += assets; }
}
"""
    steps = [AttackStep(index=0, actor="attacker", action="deposit",
                        params={"assets": 1}, target_contract="NoSupply")]
    candidate = render_source_poc({"Vault.sol": source}, "NoSupply", "Vault.sol",
                                  steps, "round-trip:share-issuance")
    assert candidate.status == "INCOMPLETE"
    assert "no public getter" in candidate.reason


def test_another_round_trip_kind_is_refused_rather_than_guessed():
    candidate = render_source_poc({"Vault.sol": SHARE_VAULT}, "ShareVault",
                                  "Vault.sol", STEPS, "round-trip:burn-redeem")
    assert candidate.status == "UNSUPPORTED"
    assert "only share-issuance is rendered" in candidate.reason


_FUND_TOKEN = """
contract Token {
    mapping(address => uint) public balanceOf;
    uint public totalSupply;
    function mint(address to, uint amount) external {
        balanceOf[to] += amount;
        totalSupply += amount;
    }
}
"""

_FUND_TOKEN_NO_MINT = """
contract Token {
    mapping(address => uint) public balanceOf;
    uint public totalSupply;
    function transferFrom(address from, address to, uint amount) external {
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }
}
"""


def test_a_seeded_token_holding_is_funded_with_a_real_mint():
    """A witness can rely on a model-seeded holding; the PoC must mint it, or
    the deployed token has no balance and the first transfer reverts."""
    from blackheart.ingest.solidity import scan_source
    from blackheart.pocgen import _seed_funding

    surfaces = {s.name: s for s in scan_source(_FUND_TOKEN)}
    steps = [
        AttackStep(index=0, actor="attacker", action="Token.approve",
                   params={"spender": "Bank", "amount": 100},
                   target_contract="ingest:Bank"),
        AttackStep(index=1, actor="attacker", action="Bank.deposit",
                   params={"amount": 10}, target_contract="ingest:Bank"),
    ]
    lines, error = _seed_funding(
        steps, surfaces, {"Token": {"balanceOf": {"attacker": 1}, "totalSupply": 1}})
    assert error is None
    text = "\n".join(lines)
    assert "vm.prank(attacker);" in text
    assert "token.mint(attacker," in text


def test_a_seeded_token_with_no_public_mint_is_refused_not_rendered():
    from blackheart.ingest.solidity import scan_source
    from blackheart.pocgen import _seed_funding

    surfaces = {s.name: s for s in scan_source(_FUND_TOKEN_NO_MINT)}
    steps = [AttackStep(index=0, actor="attacker", action="Token.transferFrom",
                        params={"from": "attacker", "to": "Bank", "amount": 10},
                        target_contract="Token")]
    lines, error = _seed_funding(
        steps, surfaces, {"Token": {"balanceOf": {"attacker": 1}, "totalSupply": 1}})
    assert lines == []
    assert error is not None and "no public mint" in error



def test_is_renderable_knows_its_forms():
    from blackheart.pocgen import is_renderable

    for ok in (
        "ether:solvency:balances",
        "RecipientBank:ether:solvency:balances",
        "solvency:asset-liability",
        "Vault:solvency:balance-totalSupply",
        "conservation:balance-totalSupply",
        "authorization:owner",
        "Vault:authorization:owner",
        "bounded:amount-100",
        "round-trip:share-issuance",
    ):
        assert is_renderable(ok), ok
    for bad in (
        "share-price-never-falls",
        "RecipientBank:share-price-never-falls",
        "round-trip:something-else",
        "manipulation:oracle",
        "",
    ):
        assert not is_renderable(bad), bad


def test_a_witness_with_no_contract_prefix_runs_on_the_target_not_the_control():
    """A bare step (a single-contract model, or the solver's own operation name)
    belongs to the target the caller names. Resolving it to a control deployed
    beside the target made the target test assert on the safe contract and fail
    for a reason unrelated to the vulnerability."""
    from blackheart.ingest.solidity import scan_source
    from blackheart.pocgen import render_protocol_poc

    files = {
        "DeepMint.sol": """
contract DeepMint {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    function tick() external { totalSupply += 0; }
    function grant() external { balances[msg.sender] += 5; }
}
""",
        "SafeMint.sol": """
contract SafeMint {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    function tick() external { totalSupply += 0; }
    function grant() external { balances[msg.sender] += 5; totalSupply += 5; }
}
""",
    }
    surfaces = {}
    for path, text in files.items():
        for surface in scan_source(text, path):
            surfaces[surface.name] = surface
    steps = [
        AttackStep(index=0, actor="attacker", action="tick", params={}),
        AttackStep(index=1, actor="attacker", action="grant", params={}),
    ]
    candidate = render_protocol_poc(
        files, surfaces, steps, "conservation:balances-totalSupply",
        control_name="SafeMint", default_target="DeepMint")
    assert candidate.rendered, candidate.reason
    target, control = candidate.solidity.split("function test_control_rejects")
    assert "new DeepMint()" in target, target
    assert "deepMint.grant()" in target, target
    assert "SafeMint" not in target.split("import")[0], target
    assert "new SafeMint()" in control, control
    assert "safeMint.grant()" in control, control
