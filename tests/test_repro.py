"""Acceptance bar for fork reproduction: specs, renderer, statuses, measurement."""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from blackheart.deployed import DeployedContract
from blackheart.ingest.solidity import ContractSurface, FunctionSurface
from blackheart.models import AttackStep
from blackheart.repro import (
    CASES,
    case,
    calls_from_steps,
    load_specs,
    measure,
    render_case,
    run_case,
    spec_from_steps,
)
from blackheart.repro.spec import Assertion, Call, ReproCase, SpecError
from blackheart.toolchain.enforce import self_test_record


def _fake_runner(*passed: str):
    """A forge stand-in: report the requested --match-test in a chosen bucket."""

    def runner(command: list[str], cwd: str, timeout: int) -> subprocess.CompletedProcess:
        name = command[command.index("--match-test") + 1]
        bucket = "passed" if name in passed else "failed"
        payload = {
            "test/Poc.t.sol": {
                "passed": [f"{name}()"] if bucket == "passed" else [],
                "failed": [f"{name}()"] if bucket == "failed" else [],
            }
        }
        return subprocess.CompletedProcess(command, 0, json.dumps(payload), "")

    return runner


# -- specs ------------------------------------------------------------------ #

def test_corpus_ids_are_unique_and_known() -> None:
    assert len({item.case_id for item in CASES}) == len(CASES)
    for item in CASES:
        assert case(item.case_id) is item


def test_unknown_case_raises() -> None:
    with pytest.raises(KeyError):
        case("does-not-exist")


def test_spec_rejects_statement_injection() -> None:
    with pytest.raises(SpecError):
        Call("target", "f()", ("1; selfdestruct(address(0))",))
    with pytest.raises(SpecError):
        Call("target", "f()", ("{",))


def test_spec_rejects_out_of_range_revert() -> None:
    with pytest.raises(SpecError):
        replace(CASES[1], control_revert_at=5)


def test_spec_rejects_missing_assertion() -> None:
    with pytest.raises(SpecError):
        replace(CASES[1], vulnerable_assertions=())


# -- renderer --------------------------------------------------------------- #

def test_every_case_renders_two_tests_without_forge_std() -> None:
    for item in CASES:
        solidity = render_case(item)
        assert "contract BlackheartReproTest" in solidity
        assert f"test_{item.test_id}_vulnerable" in solidity
        assert f"test_{item.test_id}_control" in solidity
        assert "forge-std" not in solidity
        assert f'import {{{item.vulnerable}' in solidity


def test_render_is_deterministic() -> None:
    assert render_case(CASES[0]) == render_case(CASES[0])


def test_zeroing_is_opt_out() -> None:
    option = replace(CASES[0], zero_deployed_balances=False)
    assert "vm.deal(address(target), 0)" not in render_case(option)
    assert "vm.deal(address(target), 0)" in render_case(CASES[0])


def test_control_uses_the_control_attack() -> None:
    solidity = render_case(case("permit-replay"))
    # The control permits carry the single-use hash; the vulnerable ones do not.
    assert solidity.count('keccak256("sig-1")') == 2
    assert 'vm.expectRevert(bytes("signature already used"))' in solidity


# -- statuses (injected runner, no forge, no network) ----------------------- #

def test_status_reproduced() -> None:
    item = CASES[0]
    outcome = run_case(
        item,
        compatibility=self_test_record(),
        rpc_url="http://127.0.0.1:1",
        runner=_fake_runner(f"test_{item.test_id}_vulnerable", f"test_{item.test_id}_control"),
    )
    assert outcome.status == "REPRODUCED"
    assert outcome.forked is True


def test_status_not_reproduced() -> None:
    item = CASES[0]
    outcome = run_case(
        item,
        compatibility=self_test_record(),
        rpc_url="http://127.0.0.1:1",
        runner=_fake_runner(f"test_{item.test_id}_control"),
    )
    assert outcome.status == "NOT_REPRODUCED"


def test_status_control_also_vulnerable() -> None:
    item = CASES[0]
    outcome = run_case(
        item,
        compatibility=self_test_record(),
        rpc_url="http://127.0.0.1:1",
        runner=_fake_runner(f"test_{item.test_id}_vulnerable"),
    )
    assert outcome.status == "CONTROL_ALSO_VULNERABLE"


def test_unavailable_without_rpc() -> None:
    outcome = run_case(CASES[0], compatibility=self_test_record(), rpc_url="")
    assert outcome.status == "UNAVAILABLE"


def test_blocked_without_compatibility() -> None:
    outcome = run_case(
        CASES[0],
        compatibility=None,
        rpc_url="http://127.0.0.1:1",
        runner=_fake_runner(),
    )
    assert outcome.status == "BLOCKED"


def test_incomplete_when_source_is_missing() -> None:
    item = replace(CASES[0], source=str(Path("/nonexistent/Historical.sol")))
    outcome = run_case(item, compatibility=self_test_record(), rpc_url="http://127.0.0.1:1")
    assert outcome.status == "INCOMPLETE"


# -- measurement ------------------------------------------------------------- #

def test_measure_aggregates() -> None:
    passed = []
    for item in CASES:
        passed += [f"test_{item.test_id}_vulnerable", f"test_{item.test_id}_control"]
    measurement = measure(
        CASES,
        compatibility=self_test_record(),
        rpc_url="http://127.0.0.1:1",
        runner=_fake_runner(*passed),
    )
    assert measurement.total == len(CASES)
    assert measurement.reproduced == len(CASES)
    assert measurement.percent_reproduced == 100.0
    assert measurement.median_seconds >= 0.0


# -- CLI --------------------------------------------------------------------- #

def _cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "blackheart", "fork-repro", *args],
        capture_output=True, text=True,
    )


def test_cli_lists_cases() -> None:
    result = _cli("--list")
    assert result.returncode == 0, result.stderr
    for item in CASES:
        assert item.case_id in result.stdout


def test_cli_unknown_case_exits_2() -> None:
    result = _cli("--case", "does-not-exist")
    assert result.returncode == 2
    assert "unknown case" in result.stderr


# -- typed arguments and external specs ------------------------------------- #

def test_typed_arguments_disambiguate_an_overload() -> None:
    solidity = render_case(case("permit-replay"))
    assert "uint256(100)" in solidity
    assert 'bytes32(keccak256("sig-1"))' in solidity


def test_arg_count_must_match_signature() -> None:
    with pytest.raises(SpecError):
        Call("target", "f(uint256)", ())


def test_from_dict_round_trip() -> None:
    assert ReproCase.from_dict(CASES[0].to_dict()) == CASES[0]


def test_load_specs_from_json(tmp_path: Path) -> None:
    path = tmp_path / "case.json"
    path.write_text(json.dumps(CASES[0].to_dict()), encoding="utf-8")
    assert load_specs([str(path)]) == [CASES[0]]


# -- attach mode ------------------------------------------------------------ #

def _attached() -> ReproCase:
    return replace(
        CASES[1],
        vulnerable_address="0x" + "11" * 20,
        control_address="0x" + "22" * 20,
    )


def test_attach_mode_casts_instead_of_deploying() -> None:
    solidity = render_case(_attached())
    assert f"VulnerableRegistry target = VulnerableRegistry(payable(0x{'11' * 20}));" in solidity
    assert f"SafeRegistry target = SafeRegistry(payable(0x{'22' * 20}));" in solidity
    assert "new VulnerableRegistry" not in solidity
    assert "vm.deal(address(target), 0)" not in solidity


def _resolver(verified: bool = True):
    def resolve(address: str, rpc_url: str, block) -> DeployedContract:
        return DeployedContract(
            address=address,
            verified=verified,
            is_contract=verified,
            proxy=verified,
            implementation="0x" + "33" * 20 if verified else "",
            limitations=[] if verified else ["no code at the address"],
        )

    return resolve


def test_attach_resolution_records_the_implementation() -> None:
    item = _attached()
    outcome = run_case(
        item,
        compatibility=self_test_record(),
        rpc_url="http://127.0.0.1:1",
        runner=_fake_runner(f"test_{item.test_id}_vulnerable", f"test_{item.test_id}_control"),
        resolver=_resolver(),
    )
    assert outcome.status == "REPRODUCED"
    assert len(outcome.deployments) == 2
    assert outcome.deployments[0].implementation == "0x" + "33" * 20


def test_attach_without_code_is_unavailable() -> None:
    item = _attached()
    outcome = run_case(
        item,
        compatibility=self_test_record(),
        rpc_url="http://127.0.0.1:1",
        runner=_fake_runner(),
        resolver=_resolver(verified=False),
    )
    assert outcome.status == "UNAVAILABLE"


def test_cli_bad_spec_exits_2() -> None:
    result = _cli("--spec", "/nonexistent/case.json")
    assert result.returncode == 2


# -- derive the attack from an engine witness ------------------------------- #

def _surface() -> ContractSurface:
    fn = FunctionSurface(
        contract="Vault", name="deposit", signature="deposit(uint256)",
        visibility="external", mutability="nonpayable", modifiers=(),
        params=("uint256 amount",), body="", line=3,
    )
    return ContractSurface(name="Vault", kind="contract", path="V.sol", line=1,
                           functions=(fn,))


def test_calls_from_steps_uses_the_typed_signature() -> None:
    steps = [AttackStep(index=0, actor="attacker", action="deposit",
                        params={"amount": 5})]
    calls = calls_from_steps(_surface(), steps)
    assert calls[0].signature == "deposit(uint256)"
    assert calls[0].args == ("5",)
    assert calls[0].caller == "address(0xA11CE)"


def test_calls_from_steps_refuses_an_unknown_function() -> None:
    with pytest.raises(SpecError):
        calls_from_steps(_surface(), [AttackStep(index=0, actor="attacker",
                                                 action="nope")])


def test_spec_from_steps_builds_a_case() -> None:
    item = spec_from_steps(
        _surface(),
        [AttackStep(index=0, actor="attacker", action="deposit", params={"amount": 5})],
        case_id="derived",
        source="V.sol",
        control="SafeVault",
        vulnerable_assertions=(Assertion("eq", "target.totalAssets()", "5", "x"),),
    )
    assert item.vulnerable == "Vault"
    assert item.attack[0].signature == "deposit(uint256)"


# -- live (slow): real forge + a real fork ---------------------------------- #

@pytest.mark.slow
@pytest.mark.live
def test_attach_mode_live_on_anvil() -> None:
    import socket
    import time
    import urllib.request

    from blackheart.engines.solidity.base import resolve_tool

    forge_paths = resolve_tool("forge")
    anvil_paths = resolve_tool("anvil")
    if not forge_paths or not anvil_paths:
        pytest.skip("forge/anvil not installed")
    forge = forge_paths.binary
    anvil = anvil_paths.binary

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    rpc = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen([anvil, "--port", str(port), "--silent"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.time() + 20
        while time.time() < deadline:
            body = b'{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}'
            request = urllib.request.Request(
                rpc, data=body, headers={"content-type": "application/json"}
            )
            try:
                with urllib.request.urlopen(request, timeout=2) as response:
                    if b'"result"' in response.read():
                        break
            except OSError:
                pass
            time.sleep(0.5)
        else:
            pytest.skip("anvil did not start")

        key = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"

        def deploy(name: str) -> str:
            result = subprocess.run(
                [forge, "create",
                 f"harnesses/historical-corpus/src/Historical.sol:{name}",
                 "--rpc-url", rpc, "--private-key", key, "--broadcast"],
                capture_output=True, text=True,
            )
            assert result.returncode == 0, result.stderr
            for line in result.stdout.splitlines():
                if line.startswith("Deployed to:"):
                    return line.split(":", 1)[1].strip()
            raise AssertionError(result.stdout)

        item = replace(
            CASES[0],
            vulnerable_address=deploy("VulnerableBank"),
            control_address=deploy("SafeBank"),
        )
        outcome = run_case(item, compatibility=self_test_record(), rpc_url=rpc)
        assert outcome.status == "REPRODUCED", outcome.reason
        assert len(outcome.deployments) == 2
        assert all(record.verified for record in outcome.deployments)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


@pytest.mark.slow
@pytest.mark.live
def test_fork_repro_live() -> None:
    from blackheart.engines.solidity.base import resolve_tool

    if resolve_tool("forge") is None:
        pytest.skip("forge is not installed")
    from blackheart.rpc import resolve_rpc

    resolution = resolve_rpc("mainnet")
    if not resolution.url:
        pytest.skip(f"no RPC resolved: {resolution.error}")
    measurement = measure(
        CASES, compatibility=self_test_record(), rpc_url=resolution.url
    )
    assert measurement.reproduced == measurement.total, [
        (outcome.case_id, outcome.status, outcome.reason) for outcome in measurement.outcomes
    ]


def test_deploy_plan_renders_multi_contract() -> None:
    source = render_case(case("reentrancy-adversarial"))
    assert 'import {AdversarialERC20} from "../src/token/AdversarialERC20.sol";' in source
    assert 'import {SafeVault} from "../src/vault/SafeVault.sol";' in source
    assert "AdversarialERC20 token = new AdversarialERC20(0);" in source
    assert "VulnerableVault vault = new VulnerableVault(token);" in source
    assert "SafeVault vault = new SafeVault(token);" in source
    assert "atk.attack(address(vault), token, uint256(100 ether));" in source


def test_adversarial_case_round_trips_through_json() -> None:
    original = case("reentrancy-adversarial")
    restored = ReproCase.from_dict(json.loads(json.dumps(original.to_dict())))
    assert restored == original


def test_assertion_from_invariant_forms() -> None:
    from blackheart.repro import assertion_from_invariant

    conservation = assertion_from_invariant("conservation:balanceOf-totalSupply")
    assert conservation.op == "ne"
    assert conservation.left == "target.balanceOf(attacker) + target.balanceOf(victim)"
    assert assertion_from_invariant("solvency:totalAssets-totalLiabilities").op == "lt"
    bounded = assertion_from_invariant("bounded:supply-100")
    assert (bounded.op, bounded.right) == ("gt", "100")
    with pytest.raises(SpecError):
        assertion_from_invariant("authorization:owner")
    authorized = assertion_from_invariant("authorization:owner",
                                          initial_owner="address(0xAD)")
    assert authorized.op == "ne"


def test_spec_from_certificate_derives_assertion() -> None:
    from blackheart.repro import spec_from_certificate

    certificate = type("Cert", (), {"inv_id": "conservation:balanceOf-totalSupply"})()
    built = spec_from_certificate(
        certificate,
        _surface(),
        [AttackStep(index=0, actor="attacker", action="deposit", params={"amount": 5})],
        case_id="derived", source="V.sol", control="SafeVault",
    )
    assert built.vulnerable_assertions[0].op == "ne"
    assert "!=" in render_case(built)


def test_pipeline_fork_repro_stage_records_unavailable_without_rpc(tmp_path) -> None:
    from blackheart.pipeline import PipelineConfig, PipelineResult, _run_fork_repro

    spec = tmp_path / "case.json"
    spec.write_text(json.dumps(case("access-control").to_dict()), encoding="utf-8")
    config = PipelineConfig(chain_id=1, address="", source_path=str(tmp_path),
                            fork_repro_spec=str(spec))
    result = PipelineResult(address="", chain_id=1)
    _run_fork_repro(config, result)
    assert result.fork_repro["status"] == "UNAVAILABLE"
